//! In-memory registration store: maps each AOR, and its domain-less
//! "sip:user" alias, to the registered contact.

const std = @import("std");

const log = std.log.scoped(.registrar);

/// Builds the "sip:{user}" alias key in `buf`, or on the heap if it does not
/// fit; the caller frees `key` iff `owned`. Returns null on OOM.
fn usernameKey(allocator: std.mem.Allocator, username: []const u8, buf: *[256]u8) ?struct { key: []const u8, owned: bool } {
    if (std.fmt.bufPrint(buf, "sip:{s}", .{username})) |key| {
        return .{ .key = key, .owned = false };
    } else |_| {
        const heap_key = allocator.print("sip:{s}", .{username}) catch return null;
        return .{ .key = heap_key, .owned = true };
    }
}

/// Returns the user part of a `sip:` AOR, borrowed from `aor`, or null if the
/// prefix is missing.
pub fn extractUsername(aor: []const u8) ?[]const u8 {
    const sip_prefix = "sip:";
    if (!std.mem.startsWith(u8, aor, sip_prefix)) {
        return null;
    }

    const after_sip = aor[sip_prefix.len..];
    const at_pos = std.mem.find(u8, after_sip, "@") orelse {
        return after_sip;
    };
    return after_sip[0..at_pos];
}

/// A registered contact binding.
pub const Contact = struct {
    address: std.Io.net.IpAddress,
    /// Expiry time (Unix seconds).
    expires_at: i64,
    /// Call-ID of the REGISTER; owned by the registrar.
    call_id: []u8,
    /// CSeq of the REGISTER.
    cseq: u32,
};

/// In-memory registration store keyed by AOR; owns its keys and Call-IDs.
pub const Registrar = struct {
    map: std.StringHashMap(Contact),
    allocator: std.mem.Allocator,
    io: std.Io,
    /// A binding was added, refreshed or removed since the last `save`.
    dirty: bool = false,
    /// Where `persist` saves; null keeps bindings in memory only.
    state_path: ?[]const u8 = null,

    /// Returns an empty registrar.
    pub fn init(allocator: std.mem.Allocator, io: std.Io) Registrar {
        return .{
            .map = std.StringHashMap(Contact).init(allocator),
            .allocator = allocator,
            .io = io,
        };
    }

    /// Frees all entries.
    pub fn deinit(self: *Registrar) void {
        var it = self.map.iterator();
        while (it.next()) |entry| {
            self.allocator.free(entry.key_ptr.*);
            self.allocator.free(entry.value_ptr.call_id);
        }
        self.map.deinit();
    }

    /// Registers or refreshes a contact under the AOR and its alias key for
    /// `expires` seconds. Returns error.DuplicateCallId if the AOR already has
    /// this Call-ID with an equal or higher CSeq.
    pub fn register(
        self: *Registrar,
        aor: []const u8,
        contact: std.Io.net.IpAddress,
        expires: u32,
        call_id: []const u8,
        cseq: u32,
    ) !void {
        const now = std.Io.Timestamp.now(self.io, std.Io.Clock.real).toSeconds();
        const expires_at = now + @as(i64, expires);
        self.dirty = true;
        const gop = try self.map.getOrPut(aor);
        if (gop.found_existing) {
            const entry = gop.value_ptr;
            if (std.mem.eql(u8, entry.call_id, call_id) and cseq <= entry.cseq) {
                return error.DuplicateCallId;
            }

            self.allocator.free(entry.call_id);
            entry.call_id = try self.allocator.dupe(u8, call_id);
            entry.address = contact;
            entry.expires_at = expires_at;
            entry.cseq = cseq;
        } else {
            errdefer _ = self.map.remove(aor);
            gop.key_ptr.* = try self.allocator.dupe(u8, aor);
            errdefer self.allocator.free(gop.key_ptr.*);
            gop.value_ptr.* = .{
                .address = contact,
                .expires_at = expires_at,
                .call_id = try self.allocator.dupe(u8, call_id),
                .cseq = cseq,
            };
        }

        if (extractUsername(aor)) |username| {
            const username_key = try self.allocator.print("sip:{s}", .{username});
            const ugop = try self.map.getOrPut(username_key);
            if (ugop.found_existing) {
                self.allocator.free(username_key);
                const entry = ugop.value_ptr;
                self.allocator.free(entry.call_id);
                entry.call_id = try self.allocator.dupe(u8, call_id);
                entry.address = contact;
                entry.expires_at = expires_at;
                entry.cseq = cseq;
            } else {
                errdefer {
                    _ = self.map.remove(username_key);
                    self.allocator.free(username_key);
                }

                ugop.key_ptr.* = username_key;
                ugop.value_ptr.* = .{
                    .address = contact,
                    .expires_at = expires_at,
                    .call_id = try self.allocator.dupe(u8, call_id),
                    .cseq = cseq,
                };
            }
        }
    }

    /// Looks up by exact AOR, then by alias, evicting an expired entry it hits.
    /// The result's call_id is borrowed until the entry changes.
    pub fn lookup(self: *Registrar, aor: []const u8) ?Contact {
        const now = std.Io.Timestamp.now(self.io, std.Io.Clock.real).toSeconds();
        if (self.map.get(aor)) |entry| {
            if (now > entry.expires_at) {
                if (self.map.fetchRemove(aor)) |kv| {
                    self.allocator.free(kv.key);
                    self.allocator.free(kv.value.call_id);
                }
                return null;
            }
            return entry;
        }
        if (extractUsername(aor)) |username| {
            var key_buf: [256]u8 = undefined;
            const k = usernameKey(self.allocator, username, &key_buf) orelse return null;
            defer if (k.owned) self.allocator.free(k.key);

            const username_key = k.key;
            if (self.map.get(username_key)) |entry| {
                if (now > entry.expires_at) {
                    if (self.map.fetchRemove(username_key)) |kv| {
                        self.allocator.free(kv.key);
                        self.allocator.free(kv.value.call_id);
                    }
                    return null;
                }
                return entry;
            }
        }
        return null;
    }

    /// Removes all expired entries and returns how many.
    pub fn sweepExpired(self: *Registrar) usize {
        const now = std.Io.Timestamp.now(self.io, std.Io.Clock.real).toSeconds();
        var removed: usize = 0;
        var it = self.map.iterator();
        while (it.next()) |entry| {
            if (entry.value_ptr.expires_at < now) {
                const key = entry.key_ptr.*;
                const call_id = entry.value_ptr.call_id;
                _ = self.map.remove(key);
                self.allocator.free(key);
                self.allocator.free(call_id);
                removed += 1;
                it = self.map.iterator();
            }
        }
        return removed;
    }

    /// Writes the bindings to `path`, one `aor ip port expires_at` line each,
    /// replacing the file atomically. AORs containing spaces or control bytes
    /// are left out: they would forge lines.
    pub fn save(self: *Registrar, path: []const u8) !void {
        var out: std.Io.Writer.Allocating = .init(self.allocator);
        defer out.deinit();
        var it = self.map.iterator();
        entries: while (it.next()) |entry| {
            for (entry.key_ptr.*) |byte| {
                if (byte <= ' ') continue :entries;
            }

            const ip = entry.value_ptr.address.ip4;
            try out.writer.print("{s} {d}.{d}.{d}.{d} {d} {d}\n", .{
                entry.key_ptr.*, ip.bytes[0], ip.bytes[1], ip.bytes[2], ip.bytes[3], ip.port, entry.value_ptr.expires_at,
            });
        }

        const tmp = try self.allocator.print("{s}.tmp", .{path});
        defer self.allocator.free(tmp);
        const dir = std.Io.Dir.cwd();
        try dir.writeFile(self.io, .{ .sub_path = tmp, .data = out.written() });
        try dir.rename(tmp, dir, path, self.io);
        self.dirty = false;
    }

    /// Restores bindings written by `save`, skipping malformed and expired lines
    /// and users not in `users`. Returns how many were restored.
    pub fn load(self: *Registrar, path: []const u8, users: *const std.StringHashMap([32]u8)) !usize {
        const data = try std.Io.Dir.cwd().readFileAlloc(self.io, path, self.allocator, .limited(1 << 20));
        defer self.allocator.free(data);

        const now = std.Io.Timestamp.now(self.io, std.Io.Clock.real).toSeconds();
        var restored: usize = 0;
        var lines = std.mem.tokenizeScalar(u8, data, '\n');
        while (lines.next()) |line| {
            var fields = std.mem.tokenizeScalar(u8, line, ' ');
            const aor = fields.next() orelse continue;
            const ip = fields.next() orelse continue;
            const port = std.fmt.parseInt(u16, fields.next() orelse continue, 10) catch continue;
            const expires_at = std.fmt.parseInt(i64, fields.next() orelse continue, 10) catch continue;
            const address = std.Io.net.Ip4Address.parse(ip, port) catch continue;
            if (expires_at <= now) continue;
            if (!users.contains(extractUsername(aor) orelse continue)) continue;
            if (self.map.contains(aor)) continue;

            const key = try self.allocator.dupe(u8, aor);
            errdefer self.allocator.free(key);
            // An empty Call-ID never matches, so the next REGISTER is accepted.
            const call_id = try self.allocator.alloc(u8, 0);
            try self.map.put(key, .{ .address = .{ .ip4 = address }, .expires_at = expires_at, .call_id = call_id, .cseq = 0 });
            restored += 1;
        }
        return restored;
    }

    /// Saves unsaved changes to `state_path`. A failure is logged: the bindings
    /// still work until a restart.
    pub fn persist(self: *Registrar) void {
        const path = self.state_path orelse return;
        if (!self.dirty) return;
        self.save(path) catch |err| {
            log.err("cannot save registrations to {s}: {}", .{ path, err });
        };
    }

    /// Removes the AOR and its alias key, if present.
    pub fn unregister(self: *Registrar, aor: []const u8) void {
        self.dirty = true;
        if (self.map.fetchRemove(aor)) |kv| {
            self.allocator.free(kv.key);
            self.allocator.free(kv.value.call_id);
        }
        if (extractUsername(aor)) |username| {
            var key_buf: [256]u8 = undefined;
            const k = usernameKey(self.allocator, username, &key_buf) orelse return;
            defer if (k.owned) self.allocator.free(k.key);

            const username_key = k.key;
            if (self.map.fetchRemove(username_key)) |kv| {
                self.allocator.free(kv.key);
                self.allocator.free(kv.value.call_id);
            }
        }
    }
};

test "bindings survive save and load" {
    const io = std.testing.io;
    const path = "registrar-state-test";
    defer std.Io.Dir.cwd().deleteFile(io, path) catch {};
    var users = std.StringHashMap([32]u8).init(std.testing.allocator);
    defer users.deinit();
    try users.put("alice", @splat('0'));
    try users.put("mallory", @splat('0'));

    const address = std.Io.net.IpAddress{ .ip4 = .{ .bytes = .{ 192, 168, 1, 5 }, .port = 5062 } };
    var before = Registrar.init(std.testing.allocator, io);
    defer before.deinit();
    try before.register("sip:alice@pbx", address, 3600, "a", 1);
    // A newline in an AOR must not forge a line for another user.
    try before.register("sip:mallory@x\nsip:alice 10.0.0.1 5060 9999999999", address, 3600, "m", 1);
    try before.save(path);
    try std.testing.expect(!before.dirty);

    var after = Registrar.init(std.testing.allocator, io);
    defer after.deinit();
    _ = try after.load(path, &users);
    const found = after.lookup("sip:alice@pbx").?;
    try std.testing.expect(std.Io.net.IpAddress.eql(&found.address, &address));
    try std.testing.expect(std.Io.net.IpAddress.eql(&after.lookup("sip:alice").?.address, &address));
    // The restored binding accepts the phone's next REGISTER.
    try after.register("sip:alice@pbx", address, 3600, "a", 1);
}

test "load skips expired, unknown and malformed lines" {
    const io = std.testing.io;
    const path = "registrar-state-skip-test";
    defer std.Io.Dir.cwd().deleteFile(io, path) catch {};
    try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = path, .data =
        \\sip:alice 10.0.0.1 5060 1
        \\sip:gone 10.0.0.1 5060 9999999999
        \\sip:alice not-an-ip 5060 9999999999
        \\garbage
        \\sip:alice 10.0.0.2 5060 9999999999
        \\
    });
    var users = std.StringHashMap([32]u8).init(std.testing.allocator);
    defer users.deinit();
    try users.put("alice", @splat('0'));

    var reg = Registrar.init(std.testing.allocator, io);
    defer reg.deinit();
    try std.testing.expectEqual(1, try reg.load(path, &users));
    try std.testing.expectEqual([4]u8{ 10, 0, 0, 2 }, reg.lookup("sip:alice").?.address.ip4.bytes);
}

test "register and lookup" {
    const io = std.testing.io;
    var registrar = Registrar.init(std.testing.allocator, io);
    defer registrar.deinit();

    const addr = std.Io.net.IpAddress{ .ip4 = std.Io.net.Ip4Address{ .bytes = .{ 192, 168, 1, 5 }, .port = 5060 } };
    try registrar.register("sip:alice@pbx.local", addr, 3600, "callid1", 1);

    const found = registrar.lookup("sip:alice@pbx.local");
    try std.testing.expect(found != null);
}

test "lookup returns null for unknown AOR" {
    const io = std.testing.io;
    var registrar = Registrar.init(std.testing.allocator, io);
    defer registrar.deinit();
    try std.testing.expect(registrar.lookup("sip:nobody@pbx.local") == null);
}

test "register refresh updates existing contact" {
    const io = std.testing.io;
    var registrar = Registrar.init(std.testing.allocator, io);
    defer registrar.deinit();

    const addr1 = std.Io.net.IpAddress{ .ip4 = std.Io.net.Ip4Address{ .bytes = .{ 192, 168, 1, 5 }, .port = 5060 } };
    const addr2 = std.Io.net.IpAddress{ .ip4 = std.Io.net.Ip4Address{ .bytes = .{ 192, 168, 1, 10 }, .port = 5060 } };

    try registrar.register("sip:alice@pbx.local", addr1, 3600, "callid1", 1);
    try registrar.register("sip:alice@pbx.local", addr2, 3600, "callid2", 2);

    const found = registrar.lookup("sip:alice@pbx.local");
    try std.testing.expect(found != null);
    try std.testing.expectEqual(addr2, found.?.address);
    try std.testing.expectEqual(@as(u32, 2), found.?.cseq);
}

test "unregister removes contact" {
    const io = std.testing.io;
    var registrar = Registrar.init(std.testing.allocator, io);
    defer registrar.deinit();

    const addr = std.Io.net.IpAddress{ .ip4 = std.Io.net.Ip4Address{ .bytes = .{ 192, 168, 1, 5 }, .port = 5060 } };
    try registrar.register("sip:alice@pbx.local", addr, 3600, "callid1", 1);

    registrar.unregister("sip:alice@pbx.local");

    const found = registrar.lookup("sip:alice@pbx.local");
    try std.testing.expect(found == null);
}

test "duplicate callid with lower cseq is rejected" {
    const io = std.testing.io;
    var registrar = Registrar.init(std.testing.allocator, io);
    defer registrar.deinit();

    const addr = std.Io.net.IpAddress{ .ip4 = std.Io.net.Ip4Address{ .bytes = .{ 192, 168, 1, 5 }, .port = 5060 } };
    try registrar.register("sip:alice@pbx.local", addr, 3600, "callid1", 5);

    const result = registrar.register("sip:alice@pbx.local", addr, 3600, "callid1", 3);
    try std.testing.expectError(error.DuplicateCallId, result);
}

test "register multiple users" {
    const io = std.testing.io;
    var registrar = Registrar.init(std.testing.allocator, io);
    defer registrar.deinit();

    const addr1 = std.Io.net.IpAddress{ .ip4 = std.Io.net.Ip4Address{ .bytes = .{ 192, 168, 1, 5 }, .port = 5060 } };
    const addr2 = std.Io.net.IpAddress{ .ip4 = std.Io.net.Ip4Address{ .bytes = .{ 192, 168, 1, 10 }, .port = 5060 } };
    const addr3 = std.Io.net.IpAddress{ .ip4 = std.Io.net.Ip4Address{ .bytes = .{ 192, 168, 1, 15 }, .port = 5060 } };

    try registrar.register("sip:alice@pbx.local", addr1, 3600, "call1", 1);
    try registrar.register("sip:bob@pbx.local", addr2, 3600, "call2", 1);
    try registrar.register("sip:charlie@pbx.local", addr3, 3600, "call3", 1);

    try std.testing.expect(registrar.lookup("sip:alice@pbx.local") != null);
    try std.testing.expect(registrar.lookup("sip:bob@pbx.local") != null);
    try std.testing.expect(registrar.lookup("sip:charlie@pbx.local") != null);
    try std.testing.expect(registrar.lookup("sip:dave@pbx.local") == null);
}

test "lookup by username works across different domains" {
    const io = std.testing.io;
    var registrar = Registrar.init(std.testing.allocator, io);
    defer registrar.deinit();

    const addr = std.Io.net.IpAddress{ .ip4 = std.Io.net.Ip4Address{ .bytes = .{ 192, 168, 1, 5 }, .port = 5060 } };

    try registrar.register("sip:alice@pbx.local", addr, 3600, "callid1", 1);
    const found1 = registrar.lookup("sip:alice@127.0.0.1:5060");
    try std.testing.expect(found1 != null);
    try std.testing.expectEqual(addr, found1.?.address);

    const found2 = registrar.lookup("sip:alice");
    try std.testing.expect(found2 != null);
    try std.testing.expectEqual(addr, found2.?.address);
}

test "sweepExpired reaps without a lookup" {
    const io = std.testing.io;
    var registrar = Registrar.init(std.testing.allocator, io);
    defer registrar.deinit();

    const addr = std.Io.net.IpAddress{ .ip4 = std.Io.net.Ip4Address{ .bytes = .{ 192, 168, 1, 5 }, .port = 5060 } };
    try registrar.register("sip:temp@pbx.local", addr, 1, "callid1", 1);
    try std.testing.expectEqual(@as(usize, 2), registrar.map.count());

    // Expiry has one-second granularity, so wait over 2s.
    std.Io.sleep(io, std.Io.Duration.fromMilliseconds(2100), .real) catch unreachable;

    try std.testing.expectEqual(@as(usize, 2), registrar.sweepExpired());
    try std.testing.expectEqual(@as(usize, 0), registrar.map.count());
}

test "absurd username falls back to heap key" {
    var registrar = Registrar.init(std.testing.allocator, std.testing.io);
    defer registrar.deinit();

    // Longer than the 256-byte key buffer, forcing the heap fallback.
    var long_user: [300]u8 = undefined;
    @memset(&long_user, 'x');
    var aor_buf: [360]u8 = undefined;
    const aor = std.fmt.bufPrint(&aor_buf, "sip:{s}@127.0.0.1:5060", .{long_user}) catch unreachable;
    try std.testing.expect(registrar.lookup(aor) == null);
    registrar.unregister(aor);
    try std.testing.expectEqual(@as(usize, 0), registrar.map.count());
}
