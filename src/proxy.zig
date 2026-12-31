//! SIP request/response handling and message building for proxying.
//! The PBX prepends its own Via on forwarded requests and strips it from responses.

const std = @import("std");

const auth = @import("auth.zig");
const reg = @import("registrar.zig");
const rtp = @import("rtp.zig");
const sdp = @import("sdp.zig");
const msg = @import("sip/message.zig");
const transport = @import("transport.zig");

const log = std.log.scoped(.proxy);

/// Answers a MESSAGE with 200 and forwards it to the registered destination,
/// or replies 404/483. The 200 means "accepted", not "delivered". The caller
/// authenticates first. Returns the response sent, a slice of `resp_buf`.
pub fn handleMessage(
    req: msg.Request,
    from_addr: std.Io.net.IpAddress,
    registrar: *reg.Registrar,
    socket: *transport.UdpSocket,
    pbx_addr: std.Io.net.IpAddress,
    branch: []const u8,
    resp_buf: []u8,
    fwd_buf: []u8,
) ![]u8 {
    if ((req.max_forwards orelse 70) == 0) {
        return reply(socket, from_addr, resp_buf, 483, "Too Many Hops", req);
    }

    const contact = registrar.lookup(extractUri(req.request_uri)) orelse
        return reply(socket, from_addr, resp_buf, 404, "Not Found", req);

    // Build before answering: a message too big to forward must not get a 200.
    const forwarded = try buildForwardedRequest(req, pbx_addr, branch, fwd_buf);
    const response = try reply(socket, from_addr, resp_buf, 200, "OK", req);
    try socket.sendTo(forwarded, contact.address);
    return response;
}

/// Sends a bodiless response and returns it for caching.
fn reply(socket: *transport.UdpSocket, to: std.Io.net.IpAddress, buf: []u8, status: u16, reason: []const u8, req: msg.Request) ![]u8 {
    const response = try buildResponse(buf, status, reason, req, null);
    try socket.sendTo(response, to);
    return response;
}

/// Reports whether the From header names `username`.
pub fn isFromUser(req: msg.Request, username: []const u8) bool {
    var uri = std.mem.splitScalar(u8, extractUri(req.from), ';');
    const user = reg.extractUsername(uri.first()) orelse return false;
    return std.mem.eql(u8, user, username);
}

/// Answers OPTIONS with 200 if the target is registered, else 404.
pub fn handleOptions(
    req: msg.Request,
    from_addr: std.Io.net.IpAddress,
    registrar: *reg.Registrar,
    socket: *transport.UdpSocket,
    resp_buf: []u8,
) !void {
    if (registrar.lookup(extractUri(req.request_uri)) != null) {
        try sendResponse(socket, from_addr, resp_buf, 200, "OK", req);
    } else {
        try sendResponse(socket, from_addr, resp_buf, 404, "Not Found", req);
    }
}

/// Forwards an ACK to the registered contact, falling back to `dest_addr`.
pub fn handleAck(
    req: msg.Request,
    dest_addr: std.Io.net.IpAddress,
    registrar: *reg.Registrar,
    socket: *transport.UdpSocket,
    pbx_addr: std.Io.net.IpAddress,
    branch: []const u8,
    fwd_buf: []u8,
) !void {
    const dest_aor = extractUri(req.request_uri);
    const contact = registrar.lookup(dest_aor);
    const actual_dest = if (contact) |c| c.address else dest_addr;
    const forwarded = try buildForwardedRequest(req, pbx_addr, branch, fwd_buf);
    try socket.sendTo(forwarded, actual_dest);
}

/// Forwards a BYE to the registered contact, falling back to `dest_addr`.
pub fn handleBye(
    req: msg.Request,
    dest_addr: std.Io.net.IpAddress,
    registrar: *reg.Registrar,
    socket: *transport.UdpSocket,
    pbx_addr: std.Io.net.IpAddress,
    branch: []const u8,
    fwd_buf: []u8,
) !std.Io.net.IpAddress {
    const dest_aor = extractUri(req.request_uri);
    const contact = registrar.lookup(dest_aor);
    const actual_dest = if (contact) |c| c.address else dest_addr;
    const forwarded = try buildForwardedRequest(req, pbx_addr, branch, fwd_buf);
    try socket.sendTo(forwarded, actual_dest);
    return actual_dest;
}

/// Answers the caller's CANCEL with 200 and sends a CANCEL to the callee
/// on the INVITE's branch.
pub fn handleCancel(
    req: msg.Request,
    caller_addr: std.Io.net.IpAddress,
    callee_addr: std.Io.net.IpAddress,
    pbx_addr: std.Io.net.IpAddress,
    invite_branch: []const u8,
    socket: *transport.UdpSocket,
    resp_buf: []u8,
    fwd_buf: []u8,
) ![]u8 {
    try sendResponse(socket, caller_addr, resp_buf, 200, "OK", req);
    const forwarded = try buildCancelRequest(req, pbx_addr, invite_branch, fwd_buf);
    try socket.sendTo(forwarded, callee_addr);
    return forwarded;
}

/// A branch that is the same for every copy of a request, so the next hop
/// recognises a retransmission.
pub fn derivedBranch(buf: *[32]u8, call_id: []const u8, client_branch: []const u8) []u8 {
    var hasher = std.hash.Wyhash.init(0);
    hasher.update(call_id);
    hasher.update(client_branch);
    return std.fmt.bufPrint(buf, "z9hG4bK{x}", .{hasher.final()}) catch unreachable;
}

/// Copies `raw` into `out` without the top Via value and returns that slice of `out`.
/// `out` must hold at least `raw.len` bytes.
fn stripTopVia(raw: []const u8, out: []u8) []u8 {
    const via_start = std.mem.find(u8, raw, "Via: ") orelse {
        @memcpy(out[0..raw.len], raw);
        return out[0..raw.len];
    };
    const line_end = std.mem.findPos(u8, raw, via_start, "\r\n") orelse {
        @memcpy(out[0..raw.len], raw);
        return out[0..raw.len];
    };

    // A Via line may fold several values ("Via: A, B"); only the first is ours.
    const prefix_end = via_start + "Via: ".len;
    var keep_end = via_start;
    var drop_end = line_end + 2;
    if (std.mem.findPos(u8, raw, prefix_end, ",")) |comma| {
        if (comma < line_end) {
            keep_end = prefix_end;
            drop_end = comma + 1;
            if (drop_end < raw.len and raw[drop_end] == ' ') drop_end += 1;
        }
    }

    const tail = raw[drop_end..];
    @memcpy(out[0..keep_end], raw[0..keep_end]);
    @memcpy(out[keep_end..][0..tail.len], tail);
    return out[0 .. raw.len - (drop_end - keep_end)];
}

/// Prints into a fixed-buffer writer, mapping overflow to BufferTooSmall.
fn emit(w: *std.Io.Writer, comptime format: []const u8, args: anytype) error{BufferTooSmall}!void {
    w.print(format, args) catch return error.BufferTooSmall;
}

/// Renders a CANCEL for `req` using the INVITE's branch. The result is a slice of `buf`.
pub fn buildCancelRequest(
    req: msg.Request,
    pbx_addr: std.Io.net.IpAddress,
    invite_branch: []const u8,
    buf: []u8,
) ![]u8 {
    var w = std.Io.Writer.fixed(buf);
    try emit(&w, "CANCEL {s} SIP/2.0\r\n", .{req.request_uri});
    try emit(&w, "Via: SIP/2.0/UDP {d}.{d}.{d}.{d}:{d};branch={s}\r\n", .{ pbx_addr.ip4.bytes[0], pbx_addr.ip4.bytes[1], pbx_addr.ip4.bytes[2], pbx_addr.ip4.bytes[3], pbx_addr.ip4.port, invite_branch });

    try emit(&w, "From: {s}\r\n", .{req.from});
    try emit(&w, "To: {s}\r\n", .{req.to});
    try emit(&w, "Call-ID: {s}\r\n", .{req.call_id});
    try emit(&w, "CSeq: {d} CANCEL\r\n", .{req.cseq_num});
    try emit(&w, "Content-Length: 0\r\n\r\n", .{});
    return w.buffered();
}

/// Relays a response to the caller minus the top Via. `buf` holds the raw response.
/// For a 2xx INVITE with SDP and a media session, records the callee's media
/// and rewrites the SDP to point at the relay.
pub fn handleResponse(
    resp: msg.Response,
    caller_addr: std.Io.net.IpAddress,
    callee_addr: std.Io.net.IpAddress,
    socket: *transport.UdpSocket,
    buf: []u8,
    rtp_sessions: *rtp.Sessions,
    media_ip: []const u8,
    allocator: std.mem.Allocator,
    fwd_buf: []u8,
) !void {
    if (resp.status_code >= 200 and resp.status_code < 300 and resp.cseq_method == .INVITE) {
        if (rtp_sessions.getSession(resp.call_id)) |session| {
            if (resp.body.len > 0) {
                const callee_sdp = try sdp.parseSdp(resp.body);
                rtp_sessions.setCallee(resp.call_id, callee_addr, callee_sdp.port, callee_sdp.payload_type);
                return relayAnswer(socket, buf, resp.body, media_ip, session.relay_caller_port, caller_addr, allocator, fwd_buf);
            }
        }
    }

    const stripped = stripTopVia(buf, fwd_buf);
    try socket.sendTo(stripped, caller_addr);
}

/// Sends the response `raw` to `dest` with its SDP `body` pointed at the relay.
pub fn relayAnswer(
    socket: *transport.UdpSocket,
    raw: []const u8,
    body: []const u8,
    media_ip: []const u8,
    relay_port: u16,
    dest: std.Io.net.IpAddress,
    allocator: std.mem.Allocator,
    fwd_buf: []u8,
) !void {
    const rewritten = try sdp.rewriteSdp(body, media_ip, relay_port, allocator);
    defer allocator.free(rewritten);
    try socket.sendTo(try buildResponseWithSdp(raw, rewritten, fwd_buf), dest);
}

/// Sends the response `raw` to `dest` without the PBX's Via.
pub fn relayResponse(socket: *transport.UdpSocket, raw: []const u8, dest: std.Io.net.IpAddress, fwd_buf: []u8) !void {
    try socket.sendTo(stripTopVia(raw, fwd_buf), dest);
}

/// Answers 100 and forwards the INVITE to `contact`. The returned `branch`
/// borrows `branch_buf` and `forwarded` borrows `fwd_buf`.
pub fn handleInvite(
    req: msg.Request,
    from_addr: std.Io.net.IpAddress,
    contact: reg.Contact,
    socket: *transport.UdpSocket,
    pbx_addr: std.Io.net.IpAddress,
    resp_buf: []u8,
    fwd_buf: []u8,
    branch_buf: *[32]u8,
    io: std.Io,
) !struct { branch: []u8, forwarded: []u8 } {
    try sendResponse(socket, from_addr, resp_buf, 100, "Trying", req);
    const branch = generateBranch(branch_buf, io);
    const forwarded = try buildForwardedRequest(req, pbx_addr, branch, fwd_buf);
    try socket.sendTo(forwarded, contact.address);
    return .{ .branch = branch, .forwarded = forwarded };
}

/// Authenticates a REGISTER, then binds or unbinds the To AOR to the sender.
/// Auth failures are answered with 401 and another user's AOR with 403.
pub fn handleRegister(
    req: msg.Request,
    from_addr: std.Io.net.IpAddress,
    registrar: *reg.Registrar,
    authenticator: *auth.Auth,
    socket: *transport.UdpSocket,
    resp_buf: []u8,
) !void {
    const username = authenticator.verifyRequest(req) catch |err| {
        const stale = err == error.StaleNonce;
        if (stale) log.info("stale nonce for {s}, re-challenging", .{req.request_uri});
        return try sendUnauthorized(socket, from_addr, authenticator, resp_buf, req, stale);
    };

    log.debug("REGISTER {s} authenticated as {s}", .{ req.request_uri, username });
    const aor = extractUri(req.to);
    // A user may only bind or unbind their own address.
    const owner = reg.extractUsername(aor) orelse "";
    if (!std.mem.eql(u8, owner, username)) {
        log.warn("REGISTER {s} refused for user {s}", .{ aor, username });
        return try sendResponse(socket, from_addr, resp_buf, 403, "Forbidden", req);
    }

    const expires = contactExpires(req.contact) orelse req.expires orelse 3600;
    if (expires == 0) {
        registrar.unregister(aor);
    } else {
        registrar.register(aor, from_addr, expires, req.call_id, req.cseq_num) catch |err| switch (err) {
            // A stale or retransmitted REGISTER still gets 200 OK.
            error.DuplicateCallId => {},
            else => return err,
        };
    }

    // Before the 200, so that an acknowledged registration survives a restart.
    registrar.persist();
    return try sendRegistered(socket, from_addr, resp_buf, req, expires);
}

/// The `expires` parameter of a Contact header, not of the URI inside it.
fn contactExpires(contact: ?[]const u8) ?u32 {
    const value = contact orelse return null;
    const params = value[std.mem.findScalar(u8, value, '>') orelse 0 ..];
    var it = std.mem.splitScalar(u8, params, ';');
    _ = it.next();
    while (it.next()) |param| {
        const eq = std.mem.findScalar(u8, param, '=') orelse continue;
        if (!std.ascii.eqlIgnoreCase(std.mem.trim(u8, param[0..eq], " "), "expires")) continue;
        return std.fmt.parseInt(u32, std.mem.trim(u8, param[eq + 1 ..], " "), 10) catch null;
    }
    return null;
}

/// Sends the 200 for a REGISTER, stating the granted lifetime.
fn sendRegistered(
    socket: *transport.UdpSocket,
    to: std.Io.net.IpAddress,
    buf: []u8,
    req: msg.Request,
    expires: u32,
) !void {
    const response = try buildResponse(buf, 200, "OK", req, null);
    // Reopen the header section to add Expires.
    const head = response.len - "Content-Length: 0\r\n\r\n".len;
    var w = std.Io.Writer.fixed(buf[head..]);
    try emit(&w, "Expires: {d}\r\nContent-Length: 0\r\n\r\n", .{expires});
    try socket.sendTo(buf[0 .. head + w.end], to);
}

/// Returns the URI inside angle brackets, or the whole header if there are none.
/// The result borrows `header`.
pub fn extractUri(header: []const u8) []const u8 {
    if (std.mem.find(u8, header, "<")) |start| {
        const end = std.mem.find(u8, header[start..], ">") orelse return header;
        return header[start + 1 .. start + end];
    }
    return header;
}

/// Renders a bodiless response echoing `req`'s headers. The result is a slice of `buf`.
pub fn buildResponse(
    buf: []u8,
    status: u16,
    reason: []const u8,
    req: msg.Request,
    www_authenticate: ?[]const u8,
) ![]u8 {
    var w = std.Io.Writer.fixed(buf);
    try emit(&w, "SIP/2.0 {d} {s}\r\n", .{ status, reason });
    // Echo the Via unchanged: adding a branch breaks transaction matching.
    try emit(&w, "Via: {s}\r\n", .{req.via});
    try emit(&w, "From: {s}\r\n", .{req.from});
    try emit(&w, "To: {s}\r\n", .{req.to});
    try emit(&w, "Call-ID: {s}\r\n", .{req.call_id});
    try emit(&w, "CSeq: {d} {s}\r\n", .{ req.cseq_num, req.cseq_method.toSlice() });
    if (www_authenticate) |wa| {
        try emit(&w, "WWW-Authenticate: {s}\r\n", .{wa});
    }
    if (req.contact) |c| {
        try emit(&w, "Contact: {s}\r\n", .{c});
    }

    try emit(&w, "Content-Length: 0\r\n\r\n", .{});
    return w.buffered();
}

/// The session interval the PBX asks for, in seconds.
pub const session_interval_s: u32 = 1800;
/// The shortest interval RFC 4028 allows, in seconds.
pub const min_session_interval_s: u32 = 90;

/// The delta-seconds of a Session-Expires value, or null if unparsable.
pub fn sessionInterval(value: []const u8) ?u32 {
    const end = std.mem.findScalar(u8, value, ';') orelse value.len;
    return std.fmt.parseInt(u32, std.mem.trim(u8, value[0..end], " "), 10) catch null;
}

/// Applies the proxy rules of RFC 4028 section 8.1 to a request: inserts
/// Session-Expires, or lowers it, never below Min-SE. Parameters are kept and a
/// new value is written to `buf`. Returns the interval to remember, or null if
/// the header is unparsable and was left alone.
pub fn requestSessionTimer(req: *msg.Request, buf: []u8) ?u32 {
    const floor = req.min_se orelse min_session_interval_s;
    const value = req.session_expires orelse "";
    const asked = if (req.session_expires == null) null else sessionInterval(value) orelse return null;
    const ceiling = @max(session_interval_s, floor);
    const chosen = if (asked) |a| (if (a < floor) floor else @min(a, ceiling)) else ceiling;
    if (asked != chosen) {
        const params = value[std.mem.findScalar(u8, value, ';') orelse value.len ..];
        req.session_expires = std.fmt.bufPrint(buf, "{d}{s}", .{ chosen, params }) catch return null;
    }
    return @max(chosen, min_session_interval_s);
}

/// Copies `raw` into `buf`, adding the headers that make the request's sender
/// the refresher (RFC 4028 section 8.2). `buf` needs 80 bytes beyond `raw`.
pub fn addSessionTimer(raw: []const u8, interval_s: u32, buf: []u8) ![]u8 {
    const head_end = (std.mem.find(u8, raw, "\r\n\r\n") orelse return error.MalformedResponse) + 2;
    var w = std.Io.Writer.fixed(buf);
    try emit(&w, "{s}Session-Expires: {d};refresher=uac\r\nRequire: timer\r\n{s}", .{ raw[0..head_end], interval_s, raw[head_end..] });
    return w.buffered();
}

/// Renders a 408 for a timed-out INVITE or UPDATE. The result is a slice of `buf`.
pub fn buildTimeoutResponse(
    buf: []u8,
    call_id: []const u8,
    cseq_num: u32,
    method: msg.Method,
    via: []const u8,
    from: []const u8,
    to: []const u8,
) ![]u8 {
    var w = std.Io.Writer.fixed(buf);
    try emit(&w, "SIP/2.0 408 Request Timeout\r\n", .{});
    try emit(&w, "Via: {s}\r\n", .{via});
    try emit(&w, "From: {s}\r\n", .{from});
    try emit(&w, "To: {s}\r\n", .{to});
    try emit(&w, "Call-ID: {s}\r\n", .{call_id});
    try emit(&w, "CSeq: {d} {s}\r\n", .{ cseq_num, method.toSlice() });
    try emit(&w, "Content-Length: 0\r\n\r\n", .{});
    return w.buffered();
}

/// Renders a bodiless response into `buf` and sends it to `to`.
pub fn sendResponse(
    socket: *transport.UdpSocket,
    to: std.Io.net.IpAddress,
    buf: []u8,
    status: u16,
    reason: []const u8,
    req: msg.Request,
) !void {
    var w = std.Io.Writer.fixed(buf);
    try emit(&w, "SIP/2.0 {d} {s}\r\n", .{ status, reason });
    try emit(&w, "Via: {s}\r\n", .{req.via});
    try emit(&w, "From: {s}\r\n", .{req.from});
    try emit(&w, "To: {s}\r\n", .{req.to});
    try emit(&w, "Call-ID: {s}\r\n", .{req.call_id});
    try emit(&w, "CSeq: {d} {s}\r\n", .{ req.cseq_num, req.cseq_method.toSlice() });
    if (req.contact) |c| {
        try emit(&w, "Contact: {s}\r\n", .{c});
    }

    try emit(&w, "Content-Length: 0\r\n\r\n", .{});
    try socket.sendTo(w.buffered(), to);
}

/// Sends a 401 with a fresh nonce challenge; `stale` marks an expired nonce.
pub fn sendUnauthorized(
    socket: *transport.UdpSocket,
    to: std.Io.net.IpAddress,
    authenticator: *auth.Auth,
    buf: []u8,
    req: msg.Request,
    stale: bool,
) !void {
    const nonce = try authenticator.issueNonce();
    var challenge_buf: [192]u8 = undefined;
    const www_auth = try auth.challenge(&challenge_buf, nonce[0..], stale);
    const response = try buildResponse(buf, 401, "Unauthorized", req, www_auth);
    try socket.sendTo(response, to);
}

/// Writes a random Via branch into `buf` and returns that slice of it.
pub fn generateBranch(buf: *[32]u8, io: std.Io) []u8 {
    var rand: [8]u8 = undefined;
    std.Io.random(io, &rand);
    const suffix = std.mem.readInt(u64, &rand, .little);
    return std.fmt.bufPrint(buf, "z9hG4bK{x}", .{suffix}) catch unreachable;
}

/// Renders `req` with the PBX Via prepended and Max-Forwards decremented.
/// Returns a slice of `buf`; fails with MaxForwardsExceeded at zero hops.
pub fn buildForwardedRequest(
    req: msg.Request,
    pbx_addr: std.Io.net.IpAddress,
    branch: []const u8,
    buf: []u8,
) ![]u8 {
    var w = std.Io.Writer.fixed(buf);
    try emit(&w, "{s} {s} SIP/2.0\r\n", .{ req.method.toSlice(), req.request_uri });
    const via_proto = "SIP/2.0/UDP";
    try emit(&w, "Via: {s} {d}.{d}.{d}.{d}:{d};branch={s}\r\n", .{ via_proto, pbx_addr.ip4.bytes[0], pbx_addr.ip4.bytes[1], pbx_addr.ip4.bytes[2], pbx_addr.ip4.bytes[3], pbx_addr.ip4.port, branch });

    try emit(&w, "Via: {s}\r\n", .{req.via});
    // Keeps ACK, BYE and re-INVITE coming through the PBX.
    if (req.method == .INVITE) {
        const ip = pbx_addr.ip4.bytes;
        try emit(&w, "Record-Route: <sip:{d}.{d}.{d}.{d}:{d};lr>\r\n", .{ ip[0], ip[1], ip[2], ip[3], pbx_addr.ip4.port });
    }

    const max_forwards = req.max_forwards orelse 70;
    if (max_forwards == 0) return error.MaxForwardsExceeded;

    try emit(&w, "Max-Forwards: {d}\r\n", .{max_forwards - 1});
    try emit(&w, "From: {s}\r\n", .{req.from});
    try emit(&w, "To: {s}\r\n", .{req.to});
    try emit(&w, "Call-ID: {s}\r\n", .{req.call_id});
    try emit(&w, "CSeq: {d} {s}\r\n", .{ req.cseq_num, req.cseq_method.toSlice() });
    if (req.contact) |c| {
        try emit(&w, "Contact: {s}\r\n", .{c});
    }
    if (req.content_type) |ct| {
        try emit(&w, "Content-Type: {s}\r\n", .{ct});
    }
    // Only the `timer` option: other extensions are not relayed.
    if (req.method == .INVITE or req.method == .UPDATE) {
        if (req.timer_supported) try emit(&w, "Supported: timer\r\n", .{});
        if (req.timer_required) try emit(&w, "Require: timer\r\n", .{});
        if (req.session_expires) |v| try emit(&w, "Session-Expires: {s}\r\n", .{v});
        if (req.min_se) |v| try emit(&w, "Min-SE: {d}\r\n", .{v});
    }

    try emit(&w, "Content-Length: {d}\r\n", .{req.body.len});
    try emit(&w, "\r\n", .{});
    if (req.body.len > 0) {
        w.writeAll(req.body) catch return error.BufferTooSmall;
    }
    return w.buffered();
}

/// Renders 501 for a request the parser rejected for its method, echoing the
/// headers a response needs from `raw`. Returns a slice of `buf`.
pub fn buildNotImplemented(raw: []const u8, buf: []u8) ![]u8 {
    const echoed = [_][]const u8{ "via", "v", "from", "f", "to", "t", "call-id", "i", "cseq" };
    var w = std.Io.Writer.fixed(buf);
    try emit(&w, "SIP/2.0 501 Not Implemented\r\n", .{});
    var lines = std.mem.splitSequence(u8, raw[0 .. std.mem.find(u8, raw, "\r\n\r\n") orelse raw.len], "\r\n");
    _ = lines.next();
    while (lines.next()) |line| {
        const colon = std.mem.findScalar(u8, line, ':') orelse continue;
        const name = std.mem.trim(u8, line[0..colon], " ");
        for (echoed) |wanted| {
            if (std.ascii.eqlIgnoreCase(name, wanted)) {
                try emit(&w, "{s}\r\n", .{line});
                break;
            }
        }
    }

    try emit(&w, "Content-Length: 0\r\n\r\n", .{});
    return w.buffered();
}

/// Rebuilds `raw` with `sdp_body`, dropping the top Via and recomputing
/// Content-Length. Returns a slice of `buf`.
fn buildResponseWithSdp(raw: []const u8, sdp_body: []const u8, buf: []u8) ![]u8 {
    // Stripping only shrinks, and raw is bounded by the receive buffer.
    var stripped_buf: [transport.max_datagram]u8 = undefined;
    const stripped = stripTopVia(raw, &stripped_buf);
    const head_end = std.mem.find(u8, stripped, "\r\n\r\n") orelse return error.MalformedResponse;
    var w = std.Io.Writer.fixed(buf);
    var lines = std.mem.splitSequence(u8, stripped[0..head_end], "\r\n");
    while (lines.next()) |line| {
        if (std.mem.findScalar(u8, line, ':')) |colon| {
            const name = std.mem.trim(u8, line[0..colon], " ");
            if (std.ascii.eqlIgnoreCase(name, "content-length") or std.ascii.eqlIgnoreCase(name, "l")) continue;
        }
        try emit(&w, "{s}\r\n", .{line});
    }

    try emit(&w, "Content-Length: {d}\r\n\r\n", .{sdp_body.len});
    w.writeAll(sdp_body) catch return error.BufferTooSmall;
    return w.buffered();
}

/// Renders the hop-by-hop ACK for a non-2xx INVITE final, reusing the top Via
/// branch. Needs no dialog. The result is a slice of `buf`.
pub fn buildErrorAck(resp: msg.Response, buf: []u8) ![]u8 {
    var vias = std.mem.splitScalar(u8, resp.via, ',');
    var uri = extractUri(resp.to);
    if (std.mem.findScalar(u8, resp.to, '<') == null) {
        uri = uri[0 .. std.mem.findScalar(u8, uri, ';') orelse uri.len];
    }

    var w = std.Io.Writer.fixed(buf);
    try emit(&w, "ACK {s} SIP/2.0\r\n", .{uri});
    try emit(&w, "Via: {s}\r\n", .{vias.first()});
    try emit(&w, "Max-Forwards: 70\r\n", .{});
    try emit(&w, "From: {s}\r\n", .{resp.from});
    try emit(&w, "To: {s}\r\n", .{resp.to});
    try emit(&w, "Call-ID: {s}\r\n", .{resp.call_id});
    try emit(&w, "CSeq: {d} ACK\r\n", .{resp.cseq_num});
    try emit(&w, "Content-Length: 0\r\n\r\n", .{});
    return w.buffered();
}

test "relayed SDP answer may exceed 4096 bytes" {
    const padding: [6000]u8 = @splat('a');
    const raw = "SIP/2.0 200 OK\r\nVia: a\r\nVia: b\r\nX-Pad: " ++ padding ++ "\r\nContent-Length: 0\r\n\r\n";
    var out: [8192]u8 = undefined;
    const got = try buildResponseWithSdp(raw, "v=0\r\n", &out);
    try std.testing.expect(std.mem.endsWith(u8, got, "Content-Length: 5\r\n\r\nv=0\r\n"));
    try std.testing.expect(got.len > 6000);
}

test "extractUri with brackets" {
    const result = extractUri("Alice <sip:alice@pbx.local>;tag=xyz");
    try std.testing.expectEqualStrings("sip:alice@pbx.local", result);
}

test "extractUri without brackets" {
    const result = extractUri("sip:alice@pbx.local");
    try std.testing.expectEqualStrings("sip:alice@pbx.local", result);
}

test "extractUri from request-uri" {
    const result = extractUri("sip:bob@192.168.1.10:5060");
    try std.testing.expectEqualStrings("sip:bob@192.168.1.10:5060", result);
}

test "extractUri with IP address and port" {
    const result = extractUri("Bob <sip:192.168.1.100:5070>");
    try std.testing.expectEqualStrings("sip:192.168.1.100:5070", result);
}

test "extractUri edge case - no angle brackets but has semicolon" {
    const result = extractUri("sip:alice@pbx.local;transport=udp");
    try std.testing.expectEqualStrings("sip:alice@pbx.local;transport=udp", result);
}

test "buildTimeoutResponse renders 408" {
    var buf: [1024]u8 = undefined;
    const out = try buildTimeoutResponse(
        &buf,
        "call-1",
        1,
        .INVITE,
        "SIP/2.0/UDP 127.0.0.1:5060;branch=z9hG4bKabc",
        "<sip:alice@127.0.0.1:5060>;tag=aliceTag",
        "<sip:bob@127.0.0.1:5060>",
    );
    try std.testing.expectEqualStrings(
        "SIP/2.0 408 Request Timeout\r\n" ++
            "Via: SIP/2.0/UDP 127.0.0.1:5060;branch=z9hG4bKabc\r\n" ++
            "From: <sip:alice@127.0.0.1:5060>;tag=aliceTag\r\n" ++
            "To: <sip:bob@127.0.0.1:5060>\r\n" ++
            "Call-ID: call-1\r\n" ++
            "CSeq: 1 INVITE\r\n" ++
            "Content-Length: 0\r\n" ++
            "\r\n",
        out,
    );
}

/// Builds a minimal INVITE request with the given Max-Forwards.
fn mfTestRequest(max_forwards: ?u32) msg.Request {
    return .{
        .method = .INVITE,
        .request_uri = "sip:bob@127.0.0.1:5060",
        .via = "SIP/2.0/UDP 127.0.0.1:5060;branch=z9hG4bKorig",
        .via_branch = "z9hG4bKorig",
        .via_branch2 = "",
        .from = "<sip:alice@127.0.0.1:5060>;tag=aliceTag",
        .from_tag = "aliceTag",
        .to = "<sip:bob@127.0.0.1:5060>",
        .to_tag = null,
        .call_id = "mf-test@127.0.0.1",
        .cseq_num = 1,
        .cseq_method = .INVITE,
        .contact = null,
        .expires = null,
        .content_type = null,
        .max_forwards = max_forwards,
        .authorization = null,
        .body = "",
    };
}

/// PBX address used by the forwarding tests.
const mfTestPbxAddr = std.Io.net.IpAddress{ .ip4 = std.Io.net.Ip4Address{ .bytes = .{ 127, 0, 0, 1 }, .port = 5060 } };

test "buildForwardedRequest decrements Max-Forwards" {
    var buf: [2048]u8 = undefined;
    const out = try buildForwardedRequest(mfTestRequest(5), mfTestPbxAddr, "z9hG4bKfwd", &buf);
    try std.testing.expect(std.mem.find(u8, out, "Max-Forwards: 4\r\n") != null);
}

test "buildForwardedRequest defaults absent Max-Forwards to 69" {
    var buf: [2048]u8 = undefined;
    const out = try buildForwardedRequest(mfTestRequest(null), mfTestPbxAddr, "z9hG4bKfwd", &buf);
    try std.testing.expect(std.mem.find(u8, out, "Max-Forwards: 69\r\n") != null);
}

test "buildForwardedRequest rejects exhausted Max-Forwards" {
    var buf: [2048]u8 = undefined;
    const out = buildForwardedRequest(mfTestRequest(0), mfTestPbxAddr, "z9hG4bKfwd", &buf);
    try std.testing.expectError(error.MaxForwardsExceeded, out);
}

test "buildResponse emits WWW-Authenticate when given" {
    var buf: [1024]u8 = undefined;
    const out = try buildResponse(&buf, 401, "Unauthorized", mfTestRequest(70), "Digest realm=\"pbx\", nonce=\"abc\", algorithm=MD5");
    try std.testing.expect(std.mem.find(u8, out, "SIP/2.0 401 Unauthorized\r\n") != null);
    try std.testing.expect(std.mem.find(u8, out, "WWW-Authenticate: Digest realm=\"pbx\", nonce=\"abc\", algorithm=MD5\r\n") != null);
}

test "buildResponse omits WWW-Authenticate when null" {
    var buf: [1024]u8 = undefined;
    const out = try buildResponse(&buf, 404, "Not Found", mfTestRequest(70), null);
    try std.testing.expect(std.mem.find(u8, out, "WWW-Authenticate:") == null);
}

test "stripTopVia removes only the first value of a folded Via" {
    var out: [512]u8 = undefined;
    const raw =
        "SIP/2.0 180 Ringing\r\n" ++
        "Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bKtop, SIP/2.0/UDP 192.168.1.5:5060;branch=z9hG4bKnext\r\n" ++
        "From: a\r\n" ++
        "\r\n";
    const stripped = stripTopVia(raw, &out);
    try std.testing.expectEqualStrings(
        "SIP/2.0 180 Ringing\r\n" ++
            "Via: SIP/2.0/UDP 192.168.1.5:5060;branch=z9hG4bKnext\r\n" ++
            "From: a\r\n" ++
            "\r\n",
        stripped,
    );
}

test "stripTopVia removes a lone Via line whole" {
    var out: [512]u8 = undefined;
    const raw =
        "SIP/2.0 200 OK\r\n" ++
        "Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bKonly\r\n" ++
        "From: a\r\n" ++
        "\r\n";
    const stripped = stripTopVia(raw, &out);
    try std.testing.expectEqualStrings(
        "SIP/2.0 200 OK\r\n" ++
            "From: a\r\n" ++
            "\r\n",
        stripped,
    );
}
