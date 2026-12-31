//! SIP Digest authentication (MD5, optional qop=auth): issues nonces, renders
//! challenges and verifies Authorization headers against an in-memory user table.

const std = @import("std");

const msg = @import("sip/message.zig");

const log = std.log.scoped(.auth);

/// Digest realm, also hashed into every HA1.
pub const realm = "pbx";
/// Lifetime of an issued nonce, in seconds.
pub const nonce_ttl_secs: i64 = 30;
/// Random bytes per nonce, before hex encoding.
pub const nonce_bytes = 16;
/// Cap on outstanding nonces; bounds growth from unauthenticated requests.
pub const max_nonces: usize = 1024;

/// Reasons a request fails authentication.
pub const AuthError = error{
    MissingCredentials,
    UnknownUser,
    UnknownNonce,
    StaleNonce,
    BadResponse,
};

/// Parsed Digest Authorization header. All slices borrow the header value;
/// absent parameters are "".
pub const Credentials = struct {
    username: []const u8,
    realm: []const u8,
    nonce: []const u8,
    /// Digest URI, hashed into HA2.
    uri: []const u8,
    /// Client's hex MD5 digest.
    response: []const u8,
    /// Quality of protection; "" for a legacy response without it.
    qop: []const u8,
    /// Nonce count, sent with qop.
    nc: []const u8,
    /// Client nonce, sent with qop.
    cnonce: []const u8,
};

/// Parses a `Digest` header with quoted or bare parameters in any order.
/// Commas inside quoted values are not supported. Returns
/// error.MissingCredentials if not Digest or username, nonce or response is absent.
pub fn parseAuthorization(raw: []const u8) !Credentials {
    var creds = Credentials{
        .username = "",
        .realm = "",
        .nonce = "",
        .uri = "",
        .response = "",
        .qop = "",
        .nc = "",
        .cnonce = "",
    };

    const trimmed = std.mem.trim(u8, raw, " ");
    const body = if (std.mem.startsWith(u8, trimmed, "Digest"))
        std.mem.trim(u8, trimmed["Digest".len..], " ")
    else
        return error.MissingCredentials;

    var it = std.mem.splitScalar(u8, body, ',');
    while (it.next()) |part| {
        const eq = std.mem.findScalar(u8, part, '=') orelse continue;
        const key = std.mem.trim(u8, part[0..eq], " ");
        var value = std.mem.trim(u8, part[eq + 1 ..], " ");
        if (value.len >= 2 and value[0] == '"' and value[value.len - 1] == '"') {
            value = value[1 .. value.len - 1];
        }
        if (std.mem.eql(u8, key, "username")) {
            creds.username = value;
        } else if (std.mem.eql(u8, key, "realm")) {
            creds.realm = value;
        } else if (std.mem.eql(u8, key, "nonce")) {
            creds.nonce = value;
        } else if (std.mem.eql(u8, key, "uri")) {
            creds.uri = value;
        } else if (std.mem.eql(u8, key, "response")) {
            creds.response = value;
        } else if (std.mem.eql(u8, key, "qop")) {
            creds.qop = value;
        } else if (std.mem.eql(u8, key, "nc")) {
            creds.nc = value;
        } else if (std.mem.eql(u8, key, "cnonce")) {
            creds.cnonce = value;
        }
    }
    if (creds.username.len == 0 or creds.nonce.len == 0 or creds.response.len == 0) {
        return error.MissingCredentials;
    }
    return creds;
}

/// Returns the lowercase MD5 hex of the concatenated parts.
fn md5Hex(parts: []const []const u8) [32]u8 {
    var hasher = std.crypto.hash.Md5.init(.{});
    for (parts) |part| hasher.update(part);
    var digest: [16]u8 = undefined;
    hasher.final(&digest);
    return std.fmt.bytesToHex(digest, .lower);
}

/// Renders a client Authorization value without qop, for tests.
/// Caller owns the result.
pub fn clientResponse(
    allocator: std.mem.Allocator,
    username: []const u8,
    password: []const u8,
    nonce: []const u8,
    method: []const u8,
    uri: []const u8,
) ![]u8 {
    const ha1 = md5Hex(&.{ username, ":", realm, ":", password });
    const ha2 = md5Hex(&.{ method, ":", uri });
    const expected = md5Hex(&.{ ha1[0..], ":", nonce, ":", ha2[0..] });
    return allocator.print(
        "Digest username=\"{s}\", realm=\"{s}\", nonce=\"{s}\", uri=\"{s}\", response=\"{s}\"",
        .{ username, realm, nonce, uri, expected },
    );
}

/// Renders a client Authorization value with qop=auth, for tests.
/// Caller owns the result.
pub fn clientResponseQop(
    allocator: std.mem.Allocator,
    username: []const u8,
    password: []const u8,
    nonce: []const u8,
    method: []const u8,
    uri: []const u8,
    cnonce: []const u8,
    nc: []const u8,
) ![]u8 {
    const ha1 = md5Hex(&.{ username, ":", realm, ":", password });
    const ha2 = md5Hex(&.{ method, ":", uri });
    const expected = md5Hex(&.{ ha1[0..], ":", nonce, ":", nc, ":", cnonce, ":auth:", ha2[0..] });
    return allocator.print(
        "Digest username=\"{s}\", realm=\"{s}\", nonce=\"{s}\", uri=\"{s}\", response=\"{s}\", qop=auth, nc={s}, cnonce=\"{s}\"",
        .{ username, realm, nonce, uri, expected, nc, cnonce },
    );
}

/// Renders a WWW-Authenticate value into `buf` and returns the written slice.
/// 192 bytes fit any issued nonce; error.WriteFailed if `buf` is too small.
pub fn challenge(buf: []u8, nonce: []const u8, stale: bool) ![]u8 {
    var w = std.Io.Writer.fixed(buf);
    if (stale) {
        try w.print(
            "Digest realm=\"{s}\", nonce=\"{s}\", algorithm=MD5, qop=\"auth\", stale=true",
            .{ realm, nonce },
        );
    } else {
        try w.print(
            "Digest realm=\"{s}\", nonce=\"{s}\", algorithm=MD5, qop=\"auth\"",
            .{ realm, nonce },
        );
    }
    return w.buffered();
}

/// Nonce and user tables; owns all their keys.
pub const Auth = struct {
    /// Outstanding nonce -> expiry (Unix seconds).
    nonces: std.StringHashMap(i64),
    /// Username -> hex HA1; passwords are not stored.
    users: std.StringHashMap([32]u8),
    allocator: std.mem.Allocator,
    io: std.Io,

    /// Returns an empty store.
    pub fn init(allocator: std.mem.Allocator, io: std.Io) Auth {
        return .{
            .nonces = std.StringHashMap(i64).init(allocator),
            .users = std.StringHashMap([32]u8).init(allocator),
            .allocator = allocator,
            .io = io,
        };
    }

    /// Frees both tables and their keys.
    pub fn deinit(self: *Auth) void {
        var nit = self.nonces.iterator();
        while (nit.next()) |entry| {
            self.allocator.free(entry.key_ptr.*);
        }

        self.nonces.deinit();
        var uit = self.users.iterator();
        while (uit.next()) |entry| {
            self.allocator.free(entry.key_ptr.*);
        }
        self.users.deinit();
    }

    /// Adds a user or replaces their password, storing only the HA1.
    pub fn addUser(self: *Auth, username: []const u8, password: []const u8) !void {
        const ha1 = md5Hex(&.{ username, ":", realm, ":", password });
        const gop = try self.users.getOrPut(username);
        if (gop.found_existing) {
            gop.value_ptr.* = ha1;
        } else {
            errdefer _ = self.users.remove(username);
            gop.key_ptr.* = try self.allocator.dupe(u8, username);
            errdefer self.allocator.free(gop.key_ptr.*);
            gop.value_ptr.* = ha1;
        }
    }

    /// Loads a users file of at most 64 KiB (see loadUsersData). Returns the
    /// number of lines loaded; read errors propagate.
    pub fn loadUsersFile(self: *Auth, path: []const u8) !usize {
        const data = try std.Io.Dir.cwd().readFileAlloc(self.io, path, self.allocator, .limited(65536));
        defer self.allocator.free(data);
        return self.loadUsersData(path, data);
    }

    /// Adds users from `user:password` lines, skipping blanks and `#` comments
    /// and logging malformed lines. `path` is only used in logs.
    pub fn loadUsersData(self: *Auth, path: []const u8, data: []const u8) !usize {
        var loaded: usize = 0;
        var lines = std.mem.splitScalar(u8, data, '\n');
        while (lines.next()) |raw| {
            const line = std.mem.trim(u8, raw, " \t\r");
            if (line.len == 0 or line[0] == '#') continue;

            const sep = std.mem.find(u8, line, ":") orelse {
                log.warn("users file {s}: skipping malformed line", .{path});
                continue;
            };

            const user = std.mem.trim(u8, line[0..sep], " \t");
            const pass = std.mem.trim(u8, line[sep + 1 ..], " \t");
            if (user.len == 0 or pass.len == 0) {
                log.warn("users file {s}: skipping malformed line", .{path});
                continue;
            }

            try self.addUser(user, pass);
            loaded += 1;
        }
        return loaded;
    }

    /// Returns the current Unix time in seconds.
    fn nowSecs(self: *Auth) i64 {
        return std.Io.Timestamp.now(self.io, std.Io.Clock.real).toSeconds();
    }

    /// Issues a hex nonce (the table keeps its own copy), dropping expired ones
    /// and evicting arbitrary entries at max_nonces.
    pub fn issueNonce(self: *Auth) ![32]u8 {
        const now = self.nowSecs();
        var it = self.nonces.iterator();
        while (it.next()) |entry| {
            if (entry.value_ptr.* <= now) {
                const expired = entry.key_ptr.*;
                _ = self.nonces.remove(expired);
                self.allocator.free(expired);
                it = self.nonces.iterator();
            }
        }

        var raw: [nonce_bytes]u8 = undefined;
        std.Io.random(self.io, &raw);
        // Evict before inserting so the fresh nonce always survives.
        while (self.nonces.count() >= max_nonces) {
            var vit = self.nonces.iterator();
            const victim = vit.next() orelse break;
            const victim_key = victim.key_ptr.*;
            _ = self.nonces.remove(victim_key);
            self.allocator.free(victim_key);
        }

        const hex = std.fmt.bytesToHex(raw, .lower);
        const key = try self.allocator.dupe(u8, hex[0..]);
        errdefer self.allocator.free(key);
        try self.nonces.put(key, now + nonce_ttl_secs);
        return hex;
    }

    /// Verifies the request's Authorization header and consumes the nonce on
    /// success. Returns the username, borrowed from the request; fails with an
    /// AuthError. A qop, if present, must be "auth" with nc and cnonce.
    pub fn verifyRequest(self: *Auth, req: msg.Request) ![]const u8 {
        const raw = req.authorization orelse return error.MissingCredentials;
        const creds = try parseAuthorization(raw);
        const ha1hex = self.users.get(creds.username) orelse return error.UnknownUser;
        const expires_at = self.nonces.get(creds.nonce) orelse return error.UnknownNonce;
        if (expires_at <= self.nowSecs()) {
            if (self.nonces.fetchRemove(creds.nonce)) |kv| {
                self.allocator.free(kv.key);
            }
            return error.StaleNonce;
        }

        const ha2 = md5Hex(&.{ req.method.toSlice(), ":", creds.uri });
        var expected: [32]u8 = undefined;
        if (creds.qop.len > 0) {
            if (!std.mem.eql(u8, creds.qop, "auth")) return error.BadResponse;
            if (creds.nc.len == 0 or creds.cnonce.len == 0) return error.BadResponse;
            expected = md5Hex(&.{ ha1hex[0..], ":", creds.nonce, ":", creds.nc, ":", creds.cnonce, ":auth:", ha2[0..] });
        } else {
            expected = md5Hex(&.{ ha1hex[0..], ":", creds.nonce, ":", ha2[0..] });
        }
        if (creds.response.len != expected.len) return error.BadResponse;

        var provided: [32]u8 = undefined;
        @memcpy(&provided, creds.response);
        if (!std.crypto.timing_safe.eql([32]u8, expected, provided)) {
            return error.BadResponse;
        }
        // Single-use: consuming the nonce prevents replay.
        if (self.nonces.fetchRemove(creds.nonce)) |kv| {
            self.allocator.free(kv.key);
        }
        return creds.username;
    }
};

test "RFC 2617 digest known-answer vector" {
    // Example vector from RFC 2617.
    const ha1 = md5Hex(&.{ "Mufasa", ":", "testrealm@host.com", ":", "Circle Of Life" });
    try std.testing.expectEqualStrings("939e7578ed9e3c518a452acee763bce9", ha1[0..]);

    const ha2 = md5Hex(&.{ "GET", ":", "/dir/index.html" });
    try std.testing.expectEqualStrings("39aff3a2bab6126f332b942af96d3366", ha2[0..]);

    const response = md5Hex(&.{
        ha1[0..],
        ":",
        "dcd98b7102dd2f0e8b11d0f600bfb0c093",
        ":",
        ha2[0..],
    });
    try std.testing.expectEqualStrings("670fd8c2df070c60b045671b8b24ff02", response[0..]);
}

test "parseAuthorization handles ordering and quoting" {
    const creds = try parseAuthorization(
        "Digest response=\"abc123\", username=\"alice\", realm=\"pbx\", uri=\"sip:pbx\", nonce=\"n1\"",
    );
    try std.testing.expectEqualStrings("alice", creds.username);
    try std.testing.expectEqualStrings("pbx", creds.realm);
    try std.testing.expectEqualStrings("n1", creds.nonce);
    try std.testing.expectEqualStrings("sip:pbx", creds.uri);
    try std.testing.expectEqualStrings("abc123", creds.response);
}

test "parseAuthorization rejects non-digest and incomplete headers" {
    try std.testing.expectError(error.MissingCredentials, parseAuthorization("Basic dXNlcg=="));
    try std.testing.expectError(error.MissingCredentials, parseAuthorization("Digest username=\"alice\""));
}

/// Builds a minimal REGISTER request carrying `auth_header`.
fn authTestRequest(auth_header: ?[]const u8) msg.Request {
    return .{
        .method = .REGISTER,
        .request_uri = "sip:pbx.local",
        .via = "SIP/2.0/UDP 127.0.0.1:5060;branch=z9hG4bKauth",
        .via_branch = "z9hG4bKauth",
        .via_branch2 = "",
        .from = "<sip:alice@pbx.local>;tag=t",
        .from_tag = "t",
        .to = "<sip:alice@pbx.local>",
        .to_tag = null,
        .call_id = "authcall",
        .cseq_num = 1,
        .cseq_method = .REGISTER,
        .contact = null,
        .expires = null,
        .content_type = null,
        .max_forwards = null,
        .authorization = auth_header,
        .body = "",
    };
}

test "verifyRequest round-trips a client response" {
    const io = std.testing.io;
    var auth = Auth.init(std.testing.allocator, io);
    defer auth.deinit();
    try auth.addUser("alice", "alicepass");

    const nonce = try auth.issueNonce();

    const header = try clientResponse(
        std.testing.allocator,
        "alice",
        "alicepass",
        nonce[0..],
        "REGISTER",
        "sip:pbx.local",
    );
    defer std.testing.allocator.free(header);

    const username = try auth.verifyRequest(authTestRequest(header));
    try std.testing.expectEqualStrings("alice", username);
}

test "verifyRequest rejects tampered and unknown credentials" {
    const io = std.testing.io;
    var auth = Auth.init(std.testing.allocator, io);
    defer auth.deinit();
    try auth.addUser("alice", "alicepass");

    const nonce = try auth.issueNonce();

    const wrong = try clientResponse(
        std.testing.allocator,
        "alice",
        "wrongpass",
        nonce[0..],
        "REGISTER",
        "sip:pbx.local",
    );
    defer std.testing.allocator.free(wrong);
    try std.testing.expectError(error.BadResponse, auth.verifyRequest(authTestRequest(wrong)));

    const ghost = try clientResponse(
        std.testing.allocator,
        "ghost",
        "nopass",
        nonce[0..],
        "REGISTER",
        "sip:pbx.local",
    );
    defer std.testing.allocator.free(ghost);
    try std.testing.expectError(error.UnknownUser, auth.verifyRequest(authTestRequest(ghost)));

    const bad_nonce = try clientResponse(
        std.testing.allocator,
        "alice",
        "alicepass",
        "deadbeefdeadbeefdeadbeefdeadbeef",
        "REGISTER",
        "sip:pbx.local",
    );
    defer std.testing.allocator.free(bad_nonce);
    try std.testing.expectError(error.UnknownNonce, auth.verifyRequest(authTestRequest(bad_nonce)));

    try std.testing.expectError(error.MissingCredentials, auth.verifyRequest(authTestRequest(null)));
}

test "verifyRequest reports stale nonces" {
    const io = std.testing.io;
    var auth = Auth.init(std.testing.allocator, io);
    defer auth.deinit();
    try auth.addUser("alice", "alicepass");

    const nonce = try auth.issueNonce();

    const entry = auth.nonces.getPtr(nonce[0..]).?;
    entry.* = auth.nowSecs() - nonce_ttl_secs - 1;

    const header = try clientResponse(
        std.testing.allocator,
        "alice",
        "alicepass",
        nonce[0..],
        "REGISTER",
        "sip:pbx.local",
    );
    defer std.testing.allocator.free(header);
    try std.testing.expectError(error.StaleNonce, auth.verifyRequest(authTestRequest(header)));
    try std.testing.expect(auth.nonces.get(nonce[0..]) == null);
}

test "issueNonce evicts past the cap" {
    const io = std.testing.io;
    var auth = Auth.init(std.testing.allocator, io);
    defer auth.deinit();

    var i: usize = 0;
    while (i < max_nonces + 5) : (i += 1) {
        _ = try auth.issueNonce();
    }
    try std.testing.expect(auth.nonces.count() <= max_nonces);
}

test "addUser stores HA1 verifiers, never passwords" {
    const io = std.testing.io;
    var auth = Auth.init(std.testing.allocator, io);
    defer auth.deinit();

    try auth.addUser("alice", "alicepass");
    const stored = auth.users.get("alice").?;
    try std.testing.expect(stored.len == 32);
    try std.testing.expect(!std.mem.eql(u8, stored[0..], "alicepass"));
    const expected_ha1 = md5Hex(&.{ "alice", ":", realm, ":", "alicepass" });
    try std.testing.expectEqual(expected_ha1, stored);
}

test "verifyRequest round-trips a qop response" {
    const io = std.testing.io;
    var auth = Auth.init(std.testing.allocator, io);
    defer auth.deinit();
    try auth.addUser("alice", "alicepass");

    const nonce = try auth.issueNonce();
    const header = try clientResponseQop(
        std.testing.allocator,
        "alice",
        "alicepass",
        nonce[0..],
        "REGISTER",
        "sip:pbx.local",
        "abcdef0123456789",
        "00000001",
    );
    defer std.testing.allocator.free(header);

    const username = try auth.verifyRequest(authTestRequest(header));
    try std.testing.expectEqualStrings("alice", username);
    try std.testing.expectError(error.UnknownNonce, auth.verifyRequest(authTestRequest(header)));
}

test "verifyRequest rejects qop tampering" {
    const io = std.testing.io;
    var auth = Auth.init(std.testing.allocator, io);
    defer auth.deinit();
    try auth.addUser("alice", "alicepass");

    const nonce = try auth.issueNonce();
    const good = try clientResponseQop(
        std.testing.allocator,
        "alice",
        "alicepass",
        nonce[0..],
        "REGISTER",
        "sip:pbx.local",
        "abcdef0123456789",
        "00000001",
    );
    defer std.testing.allocator.free(good);

    const tampered_nc = try std.mem.replaceOwned(u8, std.testing.allocator, good, "nc=00000001", "nc=00000002");
    defer std.testing.allocator.free(tampered_nc);
    try std.testing.expectError(error.BadResponse, auth.verifyRequest(authTestRequest(tampered_nc)));

    const tampered_qop = try std.mem.replaceOwned(u8, std.testing.allocator, good, "qop=auth", "qop=auth-int");
    defer std.testing.allocator.free(tampered_qop);
    try std.testing.expectError(error.BadResponse, auth.verifyRequest(authTestRequest(tampered_qop)));

    const stripped = try std.mem.replaceOwned(u8, std.testing.allocator, good, ", cnonce=\"abcdef0123456789\"", "");
    defer std.testing.allocator.free(stripped);
    try std.testing.expectError(error.BadResponse, auth.verifyRequest(authTestRequest(stripped)));
}

test "loadUsersData parses, skips junk, never retains passwords" {
    const io = std.testing.io;
    var auth = Auth.init(std.testing.allocator, io);
    defer auth.deinit();

    const loaded = try auth.loadUsersData("test", "# comment\n" ++
        "\n" ++
        "alice:alicepass\r\n" ++
        "  bob  :  bobpass  \n" ++
        "no-separator-here\n" ++
        ":empty-user\n" ++
        "empty-pass:\n" ++
        "alice:newpass\n");
    // The repeated alice line counts as loaded and overwrites the first.
    try std.testing.expectEqual(@as(usize, 3), loaded);
    try std.testing.expectEqual(md5Hex(&.{ "alice", ":", realm, ":", "newpass" }), auth.users.get("alice").?);
    try std.testing.expectEqual(md5Hex(&.{ "bob", ":", realm, ":", "bobpass" }), auth.users.get("bob").?);
    try std.testing.expect(auth.users.count() == 2);
}

test "loadUsersFile round-trips through the filesystem" {
    const io = std.testing.io;
    var auth = Auth.init(std.testing.allocator, io);
    defer auth.deinit();

    const path = "test-users.tmp";
    try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = path, .data = "carol:carolpass\n" });
    defer std.Io.Dir.cwd().deleteFile(io, path) catch {};

    const loaded = try auth.loadUsersFile(path);
    try std.testing.expectEqual(@as(usize, 1), loaded);
    try std.testing.expectEqual(md5Hex(&.{ "carol", ":", realm, ":", "carolpass" }), auth.users.get("carol").?);

    try std.testing.expectError(error.FileNotFound, auth.loadUsersFile("no-such-users-file"));
}
