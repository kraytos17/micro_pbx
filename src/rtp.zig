//! RTP header parsing, per-call media sessions and packet relay.

const std = @import("std");
const net = std.Io.net;

const transport = @import("transport.zig");

const log = std.log.scoped(.rtp);

/// Fixed 12-byte RTP header; multi-byte fields are native-endian once parsed.
pub const Header = packed struct {
    /// Number of 4-byte CSRC entries after the fixed header.
    csrc_count: u4,
    /// Set if a header extension follows the CSRC list.
    extension: u1,
    /// Set if the payload ends in padding.
    padding: u1,
    version: u2,
    payload_type: u7,
    marker: u1,
    sequence: u16,
    timestamp: u32,
    /// Synchronization source identifier.
    ssrc: u32,

    /// Parses the fixed header. Returns error.PacketTooShort or
    /// error.InvalidVersion.
    pub fn parse(data: []const u8) !Header {
        if (data.len < 12) return error.PacketTooShort;
        const h = std.mem.bytesAsValue(Header, data[0..12]);
        var parsed = h.*;
        parsed.sequence = std.mem.bigToNative(u16, parsed.sequence);
        parsed.timestamp = std.mem.bigToNative(u32, parsed.timestamp);
        parsed.ssrc = std.mem.bigToNative(u32, parsed.ssrc);
        if (parsed.version != 2) return error.InvalidVersion;
        return parsed;
    }

    /// Returns the payload of packet `data` without CSRCs, extension or
    /// padding; borrows `data`, "" if truncated.
    pub fn payload(self: *const Header, data: []const u8) []const u8 {
        var header_len: usize = 12 + (self.csrc_count * 4);
        if (self.extension == 1) {
            if (header_len + 4 > data.len) return "";
            const ext_words = std.mem.bigToNative(u16, std.mem.bytesAsValue(u16, data[header_len + 2 ..][0..2]).*);
            header_len += 4 + (@as(usize, ext_words) * 4);
        }
        if (header_len > data.len) return "";

        var payload_data = data[header_len..];
        if (self.padding == 1 and payload_data.len > 0) {
            const pad_len = payload_data[payload_data.len - 1];
            if (pad_len <= payload_data.len) {
                payload_data = payload_data[0 .. payload_data.len - pad_len];
            }
        }
        return payload_data;
    }
};

/// Media state of one call, keyed by SIP Call-ID. Media flows
/// UA -> PBX relay port -> UA.
pub const Session = struct {
    /// Borrows the owning map's key.
    call_id: []u8,
    /// Caller's media address, from its SDP.
    caller_ip: net.IpAddress,
    /// Caller's media port, from its SDP.
    caller_rtp_port: u16,
    /// Callee's media address; unspecified until answered.
    callee_ip: net.IpAddress,
    /// Callee's media port; 0 until answered.
    callee_rtp_port: u16,
    /// PBX relay port advertised to the caller.
    relay_caller_port: u16,
    /// PBX relay port advertised to the callee.
    relay_callee_port: u16,
    /// Bound to `relay_caller_port`; owned, closed by removeSession/deinit.
    caller_sock: transport.UdpSocket,
    /// Bound to `relay_callee_port`; owned, closed by removeSession/deinit.
    callee_sock: transport.UdpSocket,
    caller_payload_type: u7,
    /// 0 until answered.
    callee_payload_type: u7,
    /// Set when a packet from either party arrives; the reader clears it.
    heard: bool = false,
    /// Packets relayed from each party, and dropped as from neither.
    from_caller: u64 = 0,
    from_callee: u64 = 0,
    rejected: u64 = 0,
    /// A rejection was already logged for the current endpoints.
    warned: bool = false,
};

/// Per socket and pass; about a second of 20ms audio.
const max_packets_per_drain = 50;
/// Port pairs tried before giving up on a new session.
const max_port_attempts = 100;

/// Allocates and tracks RTP sessions and their relay ports.
pub const Sessions = struct {
    sessions: std.StringHashMap(Session),
    /// Base of the next relay port pair.
    next_port: u16,
    allocator: std.mem.Allocator,
    io: std.Io,
    /// Local address for relay sockets.
    bind_ip: [4]u8,

    /// Returns an empty table.
    pub fn init(allocator: std.mem.Allocator, io: std.Io, bind_ip: [4]u8) Sessions {
        return .{
            .sessions = std.StringHashMap(Session).init(allocator),
            .next_port = 10000,
            .allocator = allocator,
            .io = io,
            .bind_ip = bind_ip,
        };
    }

    /// Closes all relay sockets and frees all sessions.
    pub fn deinit(self: *Sessions) void {
        var it = self.sessions.iterator();
        while (it.next()) |entry| {
            entry.value_ptr.caller_sock.deinit();
            entry.value_ptr.callee_sock.deinit();
            self.allocator.free(entry.key_ptr.*);
        }
        self.sessions.deinit();
    }

    /// Adds an unanswered session, replacing any for `call_id`, and returns a
    /// copy of it; use getSession to mutate. Fails with NoRelayPorts when no
    /// port pair can be bound, or on OOM.
    pub fn createSession(
        self: *Sessions,
        call_id: []const u8,
        caller_port: u16,
        caller_ip: net.IpAddress,
        caller_pt: u7,
    ) !Session {
        self.removeSession(call_id);
        var pair = try self.bindPair();
        errdefer {
            pair.caller.deinit();
            pair.callee.deinit();
        }

        const call_id_owned = try self.allocator.dupe(u8, call_id);
        errdefer self.allocator.free(call_id_owned);
        const session = Session{
            .call_id = call_id_owned,
            .caller_ip = caller_ip,
            .caller_rtp_port = caller_port,
            .callee_ip = .{ .ip4 = net.Ip4Address.unspecified(0) },
            // Port 0 means unanswered; relayPacket relies on it.
            .callee_rtp_port = 0,
            .relay_caller_port = pair.port,
            .relay_callee_port = pair.port + 2,
            .caller_sock = pair.caller,
            .callee_sock = pair.callee,
            .caller_payload_type = caller_pt,
            .callee_payload_type = 0,
        };

        try self.sessions.put(call_id_owned, session);
        return session;
    }

    /// Opens both relay sockets on the next free port pair.
    fn bindPair(self: *Sessions) error{NoRelayPorts}!struct { port: u16, caller: transport.UdpSocket, callee: transport.UdpSocket } {
        for (0..max_port_attempts) |_| {
            if (self.next_port > 60000) self.next_port = 10000;
            const port = self.next_port;
            self.next_port += 4;
            var caller = transport.UdpSocket.initOn(self.io, self.bind_ip, port) catch continue;
            const callee = transport.UdpSocket.initOn(self.io, self.bind_ip, port + 2) catch {
                caller.deinit();
                continue;
            };
            return .{ .port = port, .caller = caller, .callee = callee };
        }
        return error.NoRelayPorts;
    }

    /// Returns the session, or null. The pointer is invalidated by table changes.
    pub fn getSession(self: *Sessions, call_id: []const u8) ?*Session {
        return self.sessions.getPtr(call_id);
    }

    /// Updates the caller's media endpoint after a re-INVITE.
    /// Unknown calls are ignored.
    pub fn setCaller(
        self: *Sessions,
        call_id: []const u8,
        caller_ip: net.IpAddress,
        caller_port: u16,
        caller_pt: u7,
    ) void {
        const session = self.sessions.getPtr(call_id) orelse return;
        session.caller_ip = caller_ip;
        session.caller_rtp_port = caller_port;
        session.caller_payload_type = caller_pt;
        session.warned = false;
    }

    /// Records the callee's media endpoint from its answer SDP.
    /// Unknown calls are ignored.
    pub fn setCallee(
        self: *Sessions,
        call_id: []const u8,
        callee_ip: net.IpAddress,
        callee_port: u16,
        callee_pt: u7,
    ) void {
        const session = self.sessions.getPtr(call_id) orelse return;
        session.callee_ip = callee_ip;
        session.callee_rtp_port = callee_port;
        session.callee_payload_type = callee_pt;
        session.warned = false;
    }

    /// Returns true if any relay socket is open, so the run loop must poll
    /// for media.
    pub fn hasOpenRelays(self: *Sessions) bool {
        return self.sessions.count() > 0;
    }

    /// Closes the call's relay sockets and removes it, if present.
    pub fn removeSession(self: *Sessions, call_id: []const u8) void {
        if (self.sessions.fetchRemove(call_id)) |kv| {
            var session = kv.value;
            log.info("call {s}: relayed {d} packets from caller, {d} from callee, rejected {d}", .{
                kv.key, session.from_caller, session.from_callee, session.rejected,
            });

            session.caller_sock.deinit();
            session.callee_sock.deinit();
            self.allocator.free(kv.key);
        }
    }

    /// Relays the packets queued on each relay socket, up to
    /// `max_packets_per_drain`; receive and send errors are ignored.
    pub fn drain(self: *Sessions, rtp_buf: []u8) void {
        const poll = transport.pollTimeout();
        var it = self.sessions.iterator();
        while (it.next()) |entry| {
            const session = entry.value_ptr;
            for ([_]*transport.UdpSocket{ &session.caller_sock, &session.callee_sock }) |sock| {
                // Capped so that a flooding peer cannot starve SIP.
                for (0..max_packets_per_drain) |_| {
                    const r = sock.recvFromTimeout(rtp_buf, poll) catch break;
                    relayPacket(r.data, r.from, session) catch continue;
                }
            }
        }
    }
};

/// Forwards an RTP packet to the other party if `from` matches a party's IPv4
/// address and port, else drops it. Sends from the destination's relay socket
/// so replies return there. Logs when each party's audio starts and, once the
/// call is answered, the first packet from anyone else. Returns header parse
/// and send errors.
pub fn relayPacket(
    packet: []const u8,
    from: net.IpAddress,
    session: *Session,
) !void {
    _ = try Header.parse(packet);
    if (std.mem.eql(u8, &from.ip4.bytes, &session.caller_ip.ip4.bytes) and
        from.ip4.port == session.caller_rtp_port)
    {
        if (session.callee_rtp_port != 0) {
            session.heard = true;
            if (session.from_caller == 0) log.info("call {s}: audio from caller started ({f})", .{ session.call_id, from });
            session.from_caller += 1;
            const dest = net.IpAddress{ .ip4 = net.Ip4Address{ .bytes = session.callee_ip.ip4.bytes, .port = session.callee_rtp_port } };
            try session.callee_sock.sendTo(packet, dest);
        }
    } else if (std.mem.eql(u8, &from.ip4.bytes, &session.callee_ip.ip4.bytes) and
        from.ip4.port == session.callee_rtp_port)
    {
        session.heard = true;
        if (session.from_callee == 0) log.info("call {s}: audio from callee started ({f})", .{ session.call_id, from });

        session.from_callee += 1;
        const dest = net.IpAddress{ .ip4 = net.Ip4Address{ .bytes = session.caller_ip.ip4.bytes, .port = session.caller_rtp_port } };
        try session.caller_sock.sendTo(packet, dest);
    } else if (session.callee_rtp_port != 0) {
        // Before the answer the callee's address is unknown, so early media
        // would be reported falsely.
        session.rejected += 1;
        if (!session.warned) {
            session.warned = true;
            const caller = net.IpAddress{ .ip4 = .{ .bytes = session.caller_ip.ip4.bytes, .port = session.caller_rtp_port } };
            const callee = net.IpAddress{ .ip4 = .{ .bytes = session.callee_ip.ip4.bytes, .port = session.callee_rtp_port } };
            log.warn("call {s}: dropping audio from {f}; expected caller {f} or callee {f}", .{ session.call_id, from, caller, callee });
        }
    }
}

test "relayPacket counts relayed and rejected packets" {
    var sessions = testSessions();
    defer sessions.deinit();
    const loopback = net.Ip4Address.loopback(0).bytes;
    const caller = net.IpAddress{ .ip4 = .{ .bytes = loopback, .port = 20000 } };
    const callee = net.IpAddress{ .ip4 = .{ .bytes = loopback, .port = 20002 } };
    const stranger = net.IpAddress{ .ip4 = .{ .bytes = loopback, .port = 20004 } };
    const packet = [_]u8{ 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 };

    _ = try sessions.createSession("call-count", caller.ip4.port, caller, 0);
    const session = sessions.getSession("call-count").?;

    // Unanswered: a stranger may be the callee's early media.
    try relayPacket(&packet, stranger, session);
    try std.testing.expectEqual(0, session.rejected);

    sessions.setCallee("call-count", callee, callee.ip4.port, 0);
    for (0..2) |_| {
        try relayPacket(&packet, caller, session);
        try relayPacket(&packet, stranger, session);
    }
    try relayPacket(&packet, callee, session);
    try std.testing.expectEqual(2, session.from_caller);
    try std.testing.expectEqual(1, session.from_callee);
    try std.testing.expectEqual(2, session.rejected);
    try std.testing.expect(session.warned);
}

test "RTP header parse basic" {
    var buf: [12]u8 = @splat(0);
    buf[0] = 0x80;
    buf[1] = 0x00;
    buf[2] = 0x12;
    buf[3] = 0x34;
    buf[4] = 0x00;
    buf[5] = 0x00;
    buf[6] = 0x00;
    buf[7] = 0x00;
    buf[8] = 0x00;
    buf[9] = 0x00;
    buf[10] = 0x00;
    buf[11] = 0x01;

    const h = try Header.parse(&buf);
    try std.testing.expectEqual(@as(u2, 2), h.version);
    try std.testing.expectEqual(@as(u7, 0), h.payload_type);
    try std.testing.expectEqual(@as(u16, 0x1234), h.sequence);
    try std.testing.expectEqual(@as(u32, 1), h.ssrc);
}

test "RTP payload with extension header skips extension bytes" {
    var buf: [20]u8 = @splat(0);
    buf[0] = 0x90; // V=2, X=1
    buf[1] = 0x00;
    buf[2] = 0x12;
    buf[3] = 0x34;
    buf[8] = 0x00;
    buf[9] = 0x01;
    buf[10] = 0x00;
    buf[11] = 0x00;

    // Extension header: profile, then length in 32-bit words.
    buf[12] = 0xBE;
    buf[13] = 0xDE;
    buf[14] = 0x00;
    buf[15] = 0x01;

    buf[16] = 0xAA;
    buf[17] = 0xBB;
    buf[18] = 0xCC;
    buf[19] = 0xDD;

    const h = try Header.parse(buf[0..12]);
    try std.testing.expectEqual(@as(u1, 1), h.extension);
    const payload = h.payload(&buf);
    try std.testing.expectEqual(@as(usize, 0), payload.len);
}

test "RTP payload with extension returns trailing payload" {
    var buf: [24]u8 = @splat(0);
    buf[0] = 0x90; // V=2, X=1
    buf[1] = 0x00;
    buf[2] = 0x12;
    buf[3] = 0x34;
    buf[8] = 0x00;
    buf[9] = 0x01;
    buf[10] = 0x00;
    buf[11] = 0x00;

    // Extension length: 1 word.
    buf[12] = 0xBE;
    buf[13] = 0xDE;
    buf[14] = 0x00;
    buf[15] = 0x01;

    buf[16] = 0xAA;
    buf[17] = 0xBB;
    buf[18] = 0xCC;
    buf[19] = 0xDD;

    buf[20] = 0x11;
    buf[21] = 0x22;
    buf[22] = 0x33;
    buf[23] = 0x44;

    const h = try Header.parse(buf[0..12]);
    const payload = h.payload(&buf);
    try std.testing.expectEqual(@as(usize, 4), payload.len);
    try std.testing.expectEqualStrings(&.{ 0x11, 0x22, 0x33, 0x44 }, payload);
}

test "RTP payload strips padding" {
    var buf: [18]u8 = @splat(0);
    buf[0] = 0xA0; // V=2, P=1
    buf[1] = 0x00;
    buf[2] = 0x12;
    buf[3] = 0x34;
    buf[8] = 0x00;
    buf[9] = 0x01;
    buf[10] = 0x00;
    buf[11] = 0x00;

    buf[12] = 0x11;
    buf[13] = 0x22;
    buf[14] = 0x33;
    buf[15] = 0x44;
    buf[16] = 0x00;
    buf[17] = 0x02; // pad length = 2

    const h = try Header.parse(buf[0..12]);
    const payload = h.payload(&buf);
    try std.testing.expectEqual(@as(usize, 4), payload.len);
    try std.testing.expectEqualStrings(&.{ 0x11, 0x22, 0x33, 0x44 }, payload);
}

fn testSessions() Sessions {
    return Sessions.init(std.testing.allocator, std.testing.io, @splat(0));
}

test "createSession skips a port pair it cannot bind" {
    var sessions = testSessions();
    defer sessions.deinit();
    // Either relay port of the first pair being busy rules the pair out.
    var blocker = try transport.UdpSocket.init(std.testing.io, 10002);
    defer blocker.deinit();

    const caller = net.IpAddress{ .ip4 = net.Ip4Address.loopback(0) };
    const session = try sessions.createSession("call-busy", 20000, caller, 0);
    try std.testing.expectEqual(10004, session.relay_caller_port);
    try std.testing.expectEqual(10006, session.relay_callee_port);
    // The half-bound first pair must have been released.
    var released = try transport.UdpSocket.init(std.testing.io, 10000);
    released.deinit();
}

test "createSession fails when every attempted pair is busy" {
    var sessions = testSessions();
    defer sessions.deinit();

    var blockers: [max_port_attempts]transport.UdpSocket = undefined;
    for (&blockers, 0..) |*blocker, i| {
        blocker.* = try transport.UdpSocket.init(std.testing.io, @intCast(10000 + 4 * i));
    }
    defer for (&blockers) |*blocker| blocker.deinit();

    const caller = net.IpAddress{ .ip4 = net.Ip4Address.loopback(0) };
    try std.testing.expectError(error.NoRelayPorts, sessions.createSession("call-full", 20000, caller, 0));
    try std.testing.expect(!sessions.hasOpenRelays());
}

test "RTP relay matches by IP and port, not port alone" {
    var sessions = testSessions();
    defer sessions.deinit();

    const caller_ip = std.Io.net.IpAddress{ .ip4 = std.Io.net.Ip4Address{ .bytes = .{ 192, 168, 1, 10 }, .port = 5070 } };

    _ = try sessions.createSession("call-1", 20000, caller_ip, 0);
    const session = sessions.getSession("call-1").?;

    var dest = try transport.UdpSocket.init(std.testing.io, 0);
    defer dest.deinit();
    const dest_addr = std.Io.net.IpAddress{ .ip4 = std.Io.net.Ip4Address.loopback(dest.socket.address.ip4.port) };
    session.callee_ip = dest_addr;
    session.callee_rtp_port = dest_addr.ip4.port;

    const packet = [_]u8{ 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x02, 0x03 };

    const matching_from = std.Io.net.IpAddress{ .ip4 = std.Io.net.Ip4Address{ .bytes = .{ 192, 168, 1, 10 }, .port = 20000 } };
    try relayPacket(&packet, matching_from, session);
    var recv_buf: [64]u8 = undefined;
    const received = try dest.recvFrom(&recv_buf);
    try std.testing.expectEqual(@as(usize, 15), received.data.len);

    const wrong_ip = std.Io.net.IpAddress{ .ip4 = std.Io.net.Ip4Address{ .bytes = .{ 192, 168, 1, 99 }, .port = 20000 } };
    try relayPacket(&packet, wrong_ip, session);

    // Had wrong_ip been forwarded, its packet would be queued ahead of this one.
    try relayPacket(&packet, matching_from, session);
    const second = try dest.recvFrom(&recv_buf);
    try std.testing.expectEqual(@as(usize, 15), second.data.len);
    try std.testing.expectEqualStrings(&packet, second.data);
}

test "RTP relay forwards callee to caller with intact bytes" {
    var sessions = testSessions();
    defer sessions.deinit();

    var dest = try transport.UdpSocket.init(std.testing.io, 0);
    defer dest.deinit();
    const dest_addr = std.Io.net.IpAddress{ .ip4 = std.Io.net.Ip4Address.loopback(dest.socket.address.ip4.port) };

    const callee_ip = std.Io.net.IpAddress{ .ip4 = std.Io.net.Ip4Address{ .bytes = .{ 192, 168, 1, 20 }, .port = 5072 } };

    _ = try sessions.createSession("call-rev", dest_addr.ip4.port, dest_addr, 0);
    const session = sessions.getSession("call-rev").?;
    session.callee_ip = callee_ip;
    session.callee_rtp_port = 30000;

    const packet = [_]u8{ 0x80, 0x08, 0xAB, 0xCD, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x02, 0xDE, 0xAD, 0xBE, 0xEF };

    const callee_from = std.Io.net.IpAddress{ .ip4 = std.Io.net.Ip4Address{ .bytes = .{ 192, 168, 1, 20 }, .port = 30000 } };
    try relayPacket(&packet, callee_from, session);

    var recv_buf: [64]u8 = undefined;
    const received = try dest.recvFrom(&recv_buf);
    try std.testing.expectEqual(@as(usize, packet.len), received.data.len);
    try std.testing.expectEqualStrings(&packet, received.data);
}

test "RTP relay drops caller packet before callee SDP arrives" {
    var sessions = testSessions();
    defer sessions.deinit();

    const caller_ip = std.Io.net.IpAddress{ .ip4 = std.Io.net.Ip4Address{ .bytes = .{ 192, 168, 1, 10 }, .port = 5070 } };
    _ = try sessions.createSession("call-nocallee", 20000, caller_ip, 0);

    const session = sessions.getSession("call-nocallee").?;
    try std.testing.expectEqual(@as(u16, 0), session.callee_ip.ip4.port);

    const packet = [_]u8{ 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01 };
    const matching_from = std.Io.net.IpAddress{ .ip4 = std.Io.net.Ip4Address{ .bytes = .{ 192, 168, 1, 10 }, .port = 20000 } };

    try relayPacket(&packet, matching_from, session);
    try std.testing.expect(!session.heard);
}

test "RTP relay ignores packets from unknown sources" {
    var sessions = testSessions();
    defer sessions.deinit();

    const caller_ip = std.Io.net.IpAddress{ .ip4 = std.Io.net.Ip4Address{ .bytes = .{ 192, 168, 1, 10 }, .port = 5070 } };
    _ = try sessions.createSession("call-unknown", 20000, caller_ip, 0);

    const packet = [_]u8{ 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01 };
    const stranger = std.Io.net.IpAddress{ .ip4 = std.Io.net.Ip4Address{ .bytes = .{ 10, 9, 9, 9 }, .port = 9999 } };
    const session = sessions.getSession("call-unknown").?;

    try relayPacket(&packet, stranger, session);
    try std.testing.expect(!session.heard);
}

test "RTP header rejects bad version and short packets" {
    var bad_version: [12]u8 = @splat(0);
    bad_version[0] = 0x00; // version 0
    try std.testing.expectError(error.InvalidVersion, Header.parse(&bad_version));

    var short: [8]u8 = @splat(0);
    short[0] = 0x80;
    try std.testing.expectError(error.PacketTooShort, Header.parse(&short));
}

test "setCallee records the answered endpoint, ignores unknown calls" {
    var sessions = testSessions();
    defer sessions.deinit();

    const caller_ip = std.Io.net.IpAddress{ .ip4 = std.Io.net.Ip4Address{ .bytes = .{ 192, 168, 1, 10 }, .port = 5070 } };
    _ = try sessions.createSession("call-1", 20000, caller_ip, 0);

    try std.testing.expectEqual(@as(u16, 0), sessions.getSession("call-1").?.callee_rtp_port);

    const callee_ip = std.Io.net.IpAddress{ .ip4 = std.Io.net.Ip4Address{ .bytes = .{ 192, 168, 1, 20 }, .port = 5072 } };
    sessions.setCallee("call-1", callee_ip, 4000, 8);

    const session = sessions.getSession("call-1").?;
    try std.testing.expectEqual(callee_ip, session.callee_ip);
    try std.testing.expectEqual(@as(u16, 4000), session.callee_rtp_port);
    try std.testing.expectEqual(@as(u7, 8), session.callee_payload_type);

    sessions.setCallee("call-missing", callee_ip, 4000, 8);
}

test "RTP relay end-to-end through session sockets, mismatched UA ports" {
    const io = std.testing.io;
    var sessions = testSessions();
    defer sessions.deinit();

    var caller = try transport.UdpSocket.init(io, 0);
    defer caller.deinit();
    const caller_port = caller.socket.address.ip4.port;
    var callee = try transport.UdpSocket.init(io, 0);
    defer callee.deinit();
    const callee_port = callee.socket.address.ip4.port;

    const loopback = std.Io.net.Ip4Address.loopback(0).bytes;
    const caller_ip = std.Io.net.IpAddress{ .ip4 = .{ .bytes = loopback, .port = 0 } };
    const callee_ip = std.Io.net.IpAddress{ .ip4 = .{ .bytes = loopback, .port = 0 } };

    _ = try sessions.createSession("call-e2e", caller_port, caller_ip, 0);
    sessions.setCallee("call-e2e", callee_ip, callee_port, 0);

    const session = sessions.getSession("call-e2e").?;
    var rtp_buf: [256]u8 = undefined;
    var recv_buf: [256]u8 = undefined;
    const pkt1 = [_]u8{ 0x80, 0x00, 0x12, 0x34, 0, 0, 0, 1, 0, 0, 0, 7, 0xAA, 0xBB };
    const pkt2 = [_]u8{ 0x80, 0x08, 0x56, 0x78, 0, 0, 0, 2, 0, 0, 0, 9, 0xCC, 0xDD };

    try caller.sendTo(&pkt1, .{ .ip4 = std.Io.net.Ip4Address.loopback(session.relay_caller_port) });
    sessions.drain(&rtp_buf);
    const got1 = try callee.recvFromTimeout(&recv_buf, transport.timeoutMs(2000));
    try std.testing.expectEqualStrings(&pkt1, got1.data);

    try callee.sendTo(&pkt2, .{ .ip4 = std.Io.net.Ip4Address.loopback(session.relay_callee_port) });
    sessions.drain(&rtp_buf);
    const got2 = try caller.recvFromTimeout(&recv_buf, transport.timeoutMs(2000));
    try std.testing.expectEqualStrings(&pkt2, got2.data);
}

test "hasOpenRelays tracks relay socket lifetime" {
    var sessions = testSessions();
    defer sessions.deinit();

    try std.testing.expect(!sessions.hasOpenRelays());

    const loopback = std.Io.net.Ip4Address.loopback(0);
    _ = try sessions.createSession("call-relayq", 20000, .{ .ip4 = loopback }, 0);
    try std.testing.expect(sessions.hasOpenRelays());

    sessions.removeSession("call-relayq");
    try std.testing.expect(!sessions.hasOpenRelays());
}
