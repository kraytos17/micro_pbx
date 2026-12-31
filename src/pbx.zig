//! Stateful PBX core: owns the call table, transactions and RTP sessions, and
//! dispatches SIP traffic.

const std = @import("std");

const auth = @import("auth.zig");
const call = @import("call.zig");
const proxy = @import("proxy.zig");
const registrar = @import("registrar.zig");
const rtp = @import("rtp.zig");
const sdp = @import("sdp.zig");
const msg = @import("sip/message.zig");
const parser = @import("sip/parser.zig");
const txn = @import("sip/transaction.zig");
const transport = @import("transport.zig");

const log = std.log.scoped(.main);

/// Interval (ms) between sweeps of expired registrations.
pub const reg_sweep_interval_ms: i64 = 60_000;
/// Maximum run-loop sleep (ms) while any RTP relay socket is open.
pub const rtp_poll_interval_ms: i64 = 20;

/// Network settings.
pub const Config = struct {
    port: u16 = 5060,
    /// Local address for all sockets; all interfaces by default.
    bind: [4]u8 = @splat(0),
    /// Address peers are told to use; see `advertisedAddress`.
    advertise: ?[4]u8 = null,

    /// `advertise`, else a specific `bind` address, else loopback.
    pub fn advertisedAddress(self: Config) [4]u8 {
        if (self.advertise) |ip| return ip;
        if (std.mem.allEqual(u8, &self.bind, 0)) return .{ 127, 0, 0, 1 };
        return self.bind;
    }
};

/// A running PBX server: owns all mutable state and the dispatch loop.
pub const Pbx = struct {
    allocator: std.mem.Allocator,
    io: std.Io,
    /// The SIP socket; RTP relay sockets belong to `rtp_sessions`.
    socket: transport.UdpSocket,
    /// Registered contacts by address-of-record.
    reg: registrar.Registrar,
    /// Digest credentials and outstanding nonces.
    auth: auth.Auth,
    /// Server-side transaction cache; dialogs hold their own client INVITE.
    txn_layer: txn.TransactionLayer,
    /// Dialogs by Call-ID; owns both keys and dialog arenas.
    calls: std.StringHashMap(call.Dialog),
    /// Media relay sessions by Call-ID.
    rtp_sessions: rtp.Sessions,
    /// Address written into Via, Record-Route and SDP.
    pbx_addr: std.Io.net.IpAddress,
    ip_text: [15]u8,
    ip_text_len: u8,
    /// Reset every event-loop iteration; dupe anything that must outlive it.
    scratch: std.heap.ArenaAllocator,
    /// Time (ms) of the last registrar sweep.
    last_reg_sweep_ms: i64,

    /// Binds the SIP socket and presizes the tables. No users exist until
    /// added to `auth`. The caller must `deinit` the result.
    pub fn init(allocator: std.mem.Allocator, io: std.Io, config: Config) !Pbx {
        const ip = config.advertisedAddress();
        var self = Pbx{
            .allocator = allocator,
            .io = io,
            .socket = try transport.UdpSocket.initOn(io, config.bind, config.port),
            .reg = registrar.Registrar.init(allocator, io),
            .auth = auth.Auth.init(allocator, io),
            .txn_layer = txn.TransactionLayer.init(allocator, io),
            .calls = std.StringHashMap(call.Dialog).init(allocator),
            .rtp_sessions = rtp.Sessions.init(allocator, io, config.bind),
            .pbx_addr = std.Io.net.IpAddress{ .ip4 = std.Io.net.Ip4Address{ .bytes = ip, .port = config.port } },
            .ip_text = undefined,
            .ip_text_len = 0,
            .scratch = std.heap.ArenaAllocator.init(allocator),
            .last_reg_sweep_ms = 0,
        };

        errdefer self.deinit();
        // Presized to the caps so a flood never triggers a rehash.
        try self.calls.ensureTotalCapacity(call.max_dialogs);
        try self.txn_layer.map.ensureTotalCapacity(txn.max_transactions);
        try self.auth.nonces.ensureTotalCapacity(auth.max_nonces);
        const text = try std.fmt.bufPrint(&self.ip_text, "{d}.{d}.{d}.{d}", .{ ip[0], ip[1], ip[2], ip[3] });
        self.ip_text_len = @intCast(text.len);
        return self;
    }

    /// Closes sockets and frees all dialogs and tables.
    pub fn deinit(self: *Pbx) void {
        self.socket.deinit();
        self.reg.deinit();
        self.auth.deinit();
        self.txn_layer.deinit();
        var it = self.calls.iterator();
        while (it.next()) |kv| {
            kv.value_ptr.arena.deinit();
            self.allocator.destroy(kv.value_ptr.arena);
            self.allocator.free(kv.key_ptr.*);
        }

        self.calls.deinit();
        self.rtp_sessions.deinit();
        self.scratch.deinit();
    }

    /// Runs the event loop forever: relays RTP, sweeps, then waits on SIP.
    pub fn run(self: *Pbx) !void {
        var recv_buf: [transport.max_datagram]u8 = undefined;
        var resp_buf: [transport.max_datagram]u8 = undefined;
        var fwd_buf: [transport.max_datagram]u8 = undefined;
        var rtp_buf: [2048]u8 = undefined;
        while (true) {
            _ = self.scratch.reset(.retain_capacity);
            self.rtp_sessions.drain(&rtp_buf);
            // Lazy expiry alone would leak contacts nobody looks up again.
            const now_ms = std.Io.Timestamp.now(self.io, std.Io.Clock.real).toMilliseconds();
            if (now_ms - self.last_reg_sweep_ms >= reg_sweep_interval_ms) {
                self.last_reg_sweep_ms = now_ms;
                const reaped = self.reg.sweepExpired();
                if (reaped > 0) log.debug("swept {} expired registrations", .{reaped});
            }

            // Capped while relays are open, or media sits unread until the
            // next SIP event.
            var sleep_ms: i64 = @min(
                self.txn_layer.nextTimeout(),
                call.nextDialogTimeout(&self.calls, now_ms),
            );
            if (self.rtp_sessions.hasOpenRelays()) {
                sleep_ms = @min(sleep_ms, rtp_poll_interval_ms);
            }
            const result = self.socket.recvFromTimeout(&recv_buf, transport.timeoutMs(sleep_ms)) catch |err| {
                if (err == error.Timeout) {
                    self.handleTimeout();
                    continue;
                }

                log.err("recvFrom error: {}", .{err});
                continue;
            };
            const message = parser.parse(result.data) catch |err| {
                self.onUnparsed(err, result.data, result.from, &resp_buf);
                continue;
            };
            switch (message) {
                .request => |req| {
                    log.info("{s} {s} call-id={s}", .{ req.method.toSlice(), req.request_uri, req.call_id });
                    switch (req.method) {
                        .REGISTER => self.onRegister(req, result.from, &resp_buf) catch |err| {
                            log.err("handleRegister error: {}", .{err});
                        },
                        .INVITE => self.onInvite(req, result.from, &resp_buf, &fwd_buf) catch |err| {
                            log.err("handleInvite error: {}", .{err});
                        },
                        .ACK => self.onAck(req, result.from, &fwd_buf) catch |err| {
                            log.err("handleAck error: {}", .{err});
                        },
                        .BYE => self.onBye(req, result.from, &fwd_buf) catch |err| {
                            log.err("handleBye error: {}", .{err});
                        },
                        .MESSAGE => self.onMessage(req, result.from, &resp_buf, &fwd_buf) catch |err| {
                            log.err("handleMessage error: {}", .{err});
                        },
                        .UPDATE => self.onUpdate(req, result.from, &resp_buf, &fwd_buf) catch |err| {
                            log.err("handleUpdate error: {}", .{err});
                        },
                        .OPTIONS => self.onOptions(req, result.from, &resp_buf) catch |err| {
                            log.err("handleOptions error: {}", .{err});
                        },
                        .CANCEL => self.onCancel(req, result.from, &resp_buf, &fwd_buf) catch |err| {
                            log.err("handleCancel error: {}", .{err});
                        },
                    }
                },
                .response => |resp| self.handleResponse(resp, result.data, result.from, &fwd_buf),
            }
        }
    }

    /// Answers requests with an unsupported method with 501; other
    /// unparsable datagrams are only logged.
    fn onUnparsed(self: *Pbx, err: anyerror, data: []const u8, from: std.Io.net.IpAddress, resp_buf: []u8) void {
        // Bare line breaks are NAT keep-alives.
        for (data) |c| {
            if (c != '\r' and c != '\n') break;
        } else return;
        if (err != error.UnknownMethod or std.mem.startsWith(u8, data, "SIP/")) {
            log.warn("parse error: {}", .{err});
            return;
        }
        const response = proxy.buildNotImplemented(data, resp_buf) catch |build_err| {
            log.warn("cannot answer unsupported method: {}", .{build_err});
            return;
        };
        self.socket.sendTo(response, from) catch |send_err| {
            log.warn("send 501 failed: {}", .{send_err});
        };
    }

    /// Authenticates and applies a REGISTER, answering `from`.
    fn onRegister(
        self: *Pbx,
        req: msg.Request,
        from: std.Io.net.IpAddress,
        resp_buf: []u8,
    ) !void {
        try proxy.handleRegister(req, from, &self.reg, &self.auth, &self.socket, resp_buf);
    }

    /// Restores registrations from `path` and saves later changes there. Call
    /// after the users are loaded.
    pub fn restoreRegistrations(self: *Pbx, path: []const u8) void {
        self.reg.state_path = path;
        if (self.reg.load(path, &self.auth.users)) |count| {
            log.info("restored {d} registrations from {s}", .{ count, path });
        } else |err| switch (err) {
            error.FileNotFound => log.info("no saved registrations at {s}", .{path}),
            else => log.warn("cannot read {s}: {}", .{ path, err }),
        }
    }

    /// Fires due transaction timers, then frees terminated transactions.
    /// Sweeping comes last: tick() returns slices borrowing map memory.
    fn handleTimeout(self: *Pbx) void {
        while (self.txn_layer.tick()) |ev| {
            switch (ev) {
                .retransmit => |r| {
                    self.socket.sendTo(r.data, r.addr) catch |err| {
                        log.err("retransmit {s} failed: {}", .{ r.branch, err });
                    };
                },
                .expired => |id| {
                    if (id.method == .INVITE) self.onInviteTimeout(id.branch);
                },
            }
        }

        // Deferred: onInviteTimeout removes dialogs, invalidating the iterator.
        const now_ms = std.Io.Timestamp.now(self.io, std.Io.Clock.real).toMilliseconds();
        var expired: std.ArrayList(txn.TransactionId) = .empty;
        defer expired.deinit(self.allocator);

        var dit = self.calls.iterator();
        while (dit.next()) |entry| {
            const dlg = entry.value_ptr;
            for ([_]*?txn.Transaction{ &dlg.cancel_txn, &dlg.invite_txn }) |slot| {
                const t = if (slot.*) |*t| t else continue;
                const ev = txn.tickOne(now_ms, t.id, t) orelse continue;
                switch (ev) {
                    .retransmit => |r| {
                        self.socket.sendTo(r.data, r.addr) catch |err| {
                            log.err("retransmit {s} failed: {}", .{ r.branch, err });
                        };
                    },
                    .expired => |id| {
                        if (id.method == .INVITE or id.method == .UPDATE) {
                            expired.append(self.allocator, id) catch |err| {
                                log.err("expiry queue failed: {}", .{err});
                            };
                        }
                    },
                }
            }
        }
        for (expired.items) |id| {
            self.onInviteTimeout(id.branch);
        }

        self.reapAbandoned(now_ms);
        self.txn_layer.sweepTerminated() catch |err| {
            log.err("sweepTerminated failed: {}", .{err});
        };
    }

    /// Sends 408 to the caller for an expired INVITE. For `reinvite` the
    /// dialog is kept; otherwise it is torn down.
    fn timeoutInviteTxn(self: *Pbx, dlg: *call.Dialog, call_id: []const u8, resp_buf: []u8, comptime reinvite: bool) void {
        const call_ctx = &dlg.call;
        // Captured by pointer: failReinvite writes the outcome back.
        const pending: ?*call.Reinvite = if (!reinvite) null else if (call_ctx.reinvite) |*r| r else return;
        const via = if (pending) |r| r.via else (call_ctx.caller_via orelse "");
        const from = if (pending) |r| r.from else (call_ctx.caller_from orelse "");
        const to = if (pending) |r| r.to else (call_ctx.caller_to orelse "");
        const cseq = if (pending) |r| r.cseq else call_ctx.invite_cseq;
        const sender = if (pending) |r| r.sender else call_ctx.caller_addr;
        const method: msg.Method = if (pending) |r| r.method else .INVITE;
        const timeout_resp = proxy.buildTimeoutResponse(resp_buf, call_id, cseq, method, via, from, to) catch |err| {
            log.err("buildTimeoutResponse failed: {}", .{err});
            return;
        };
        self.socket.sendTo(timeout_resp, sender) catch |err| {
            log.err("send 408 failed: {}", .{err});
            return;
        };
        if (pending) |r| {
            log.info("call {s} {s} timed out (408), dialog kept", .{ call_id, refreshName(r.method) });
            self.failReinvite(dlg, r);
        } else {
            log.info("call {s} terminated (408 Request Timeout)", .{call_id});
            self.dropCall(call_id);
        }
    }

    /// Drops dialogs past their deadline: a BYE never answered, a 2xx never
    /// ACKed, a session not refreshed, or a call gone silent.
    fn reapAbandoned(self: *Pbx, now_ms: i64) void {
        var it = self.calls.iterator();
        while (it.next()) |entry| {
            const ctx = &entry.value_ptr.call;
            if (self.rtp_sessions.getSession(entry.key_ptr.*)) |session| {
                if (session.heard) {
                    session.heard = false;
                    ctx.last_activity_ms = now_ms;
                }
            }

            const at = ctx.deadline() orelse continue;
            if (now_ms < at) continue;
            const reason = if (ctx.bye_deadline_ms != null)
                "BYE unanswered"
            else if (ctx.state == .answered)
                "no ACK"
            else if (ctx.session_deadline_ms != null and now_ms >= ctx.session_deadline_ms.?)
                "session expired"
            else
                "idle";

            log.info("call {s} removed, {s}", .{ entry.key_ptr.*, reason });
            self.dropCall(entry.key_ptr.*);
            it = self.calls.iterator();
        }
    }

    /// Marks a re-INVITE or UPDATE as failed. A re-INVITE sender's ACK is then
    /// absorbed.
    fn failReinvite(self: *Pbx, dlg: *call.Dialog, r: *call.Reinvite) void {
        r.outcome = .failed;
        if (r.method == .INVITE) {
            if (r.from_callee) {
                dlg.call.callee_rejected_cseq = r.cseq;
            } else {
                dlg.call.caller_rejected_cseq = r.cseq;
            }
        }
        dlg.completeInviteTxn(std.Io.Timestamp.now(self.io, std.Io.Clock.real).toMilliseconds());
    }

    /// Records one side's media endpoint.
    fn setMedia(self: *Pbx, call_id: []const u8, callee: bool, ip: std.Io.net.IpAddress, offer: call.Offer) void {
        if (callee) {
            self.rtp_sessions.setCallee(call_id, ip, offer.port, offer.payload_type);
        } else {
            self.rtp_sessions.setCaller(call_id, ip, offer.port, offer.payload_type);
        }
    }

    /// Tears down a dialog and its media. Media goes first because `call_id`
    /// may borrow the dialog table's key.
    fn dropCall(self: *Pbx, call_id: []const u8) void {
        self.rtp_sessions.removeSession(call_id);
        call.removeCall(&self.calls, self.allocator, call_id);
    }

    /// CANCELs a timed-out leg. No-op unless a provisional was received
    /// (RFC 3261).
    fn cancelTimedOutLeg(self: *Pbx, dlg: *call.Dialog) void {
        const t = if (dlg.invite_txn) |*t| t else return;
        if (!t.provisional or t.id.method != .INVITE) return;

        const invite = parser.parse(t.request_buf) catch |err| {
            log.err("unparseable INVITE leg: {}", .{err});
            return;
        };

        var buf: [2048]u8 = undefined;
        const cancel = proxy.buildCancelRequest(invite.request, self.pbx_addr, t.id.branch, &buf) catch |err| {
            log.err("buildCancelRequest failed: {}", .{err});
            return;
        };
        self.socket.sendTo(cancel, t.remote_addr) catch |err| {
            log.err("send CANCEL to callee failed: {}", .{err});
        };
    }

    /// Handles Timer B expiry of the initial or re-INVITE leg with `branch`.
    fn onInviteTimeout(self: *Pbx, branch: []const u8) void {
        var it = self.calls.iterator();
        while (it.next()) |kv| {
            const dlg = kv.value_ptr;
            const call_ctx = &dlg.call;
            const call_id = kv.key_ptr.*;
            var resp_buf: [2048]u8 = undefined;
            if (call_ctx.invite_branch) |invite_branch| {
                if (std.mem.eql(u8, invite_branch, branch)) {
                    self.cancelTimedOutLeg(dlg);
                    self.timeoutInviteTxn(dlg, call_id, &resp_buf, false);
                    return;
                }
            }
            // A re-INVITE branch: the established dialog must survive.
            if (dlg.invite_txn) |*t| {
                if (std.mem.eql(u8, t.id.branch, branch)) {
                    self.cancelTimedOutLeg(dlg);
                    self.timeoutInviteTxn(dlg, call_id, &resp_buf, true);
                    return;
                }
            }
        }
    }

    /// Caches a final response under the request's branch for retransmit
    /// replay. Failures are only logged.
    fn cacheResponse(
        self: *Pbx,
        branch: []const u8,
        method: msg.Method,
        data: []u8,
        to: std.Io.net.IpAddress,
    ) void {
        // A full table is expected under load; the response already went out.
        self.txn_layer.createNonInviteTransaction(branch, method, data, to) catch |err| {
            log.warn("dropped cache entry: {}", .{err});
            return;
        };
        self.txn_layer.storeResponse(branch, method, data) catch |err| {
            log.warn("dropped cached response: {}", .{err});
        };
    }

    /// Handles an INVITE: replay, challenge, forward, re-INVITE or absorb.
    fn onInvite(
        self: *Pbx,
        req: msg.Request,
        from: std.Io.net.IpAddress,
        resp_buf: []u8,
        fwd_buf: []u8,
    ) !void {
        const arena = self.scratch.allocator();
        // Loop protection precedes even retransmission replay.
        if ((req.max_forwards orelse 70) == 0) {
            log.warn("INVITE {s} rejected: Max-Forwards exhausted", .{req.request_uri});
            try proxy.sendResponse(&self.socket, from, resp_buf, 483, "Too Many Hops", req);
            return;
        }

        const txn_id: txn.TransactionId = .{ .branch = req.via_branch, .method = .INVITE };
        if (self.txn_layer.isRetransmission(txn_id)) {
            log.info("INVITE retransmission detected for branch {s}", .{req.via_branch});
            if (self.txn_layer.getTransaction(req.via_branch, .INVITE)) |existing_txn| {
                if (existing_txn.response_buf) |cached_resp| {
                    try self.socket.sendTo(cached_resp, from);
                    return;
                }
            }
        }

        var dlg_ptr: ?*call.Dialog = null;
        if (self.calls.getPtr(req.call_id)) |dlg| {
            if (dlg.call.state == .terminated) {
                self.dropCall(req.call_id);
            } else {
                dlg_ptr = dlg;
            }
        }

        // A copy, so that a 401 or 404 leaves no dialog state behind.
        const call_ctx: call.Call = if (dlg_ptr) |d| d.call else .{ .caller_addr = from };
        if (call_ctx.state == .proceeding and call_ctx.callee_contact_addr == null) {
            // Authenticate before lookup to prevent user enumeration.
            // Retransmits reuse a consumed nonce, so they skip this branch.
            const username = self.auth.verifyRequest(req) catch |err| {
                const stale = err == error.StaleNonce;
                if (stale) log.info("stale nonce for {s}, re-challenging", .{req.request_uri});
                try proxy.sendUnauthorized(&self.socket, from, &self.auth, resp_buf, req, stale);
                return;
            };

            log.debug("INVITE {s} authenticated as {s}", .{ req.request_uri, username });
            if (!proxy.isFromUser(req, username)) {
                log.warn("INVITE from {s} refused for user {s}", .{ req.from, username });
                const forbidden = try proxy.buildResponse(resp_buf, 403, "Forbidden", req, null);
                try self.socket.sendTo(forbidden, from);
                self.cacheResponse(req.via_branch, .INVITE, forbidden, from);
                return;
            }

            const dest_aor = proxy.extractUri(req.request_uri);
            const contact = self.reg.lookup(dest_aor) orelse {
                log.warn("INVITE {s} not found, sending 404", .{dest_aor});
                const response_404 = try proxy.buildResponse(resp_buf, 404, "Not Found", req, null);
                try self.socket.sendTo(response_404, from);
                self.cacheResponse(req.via_branch, .INVITE, response_404, from);
                return;
            };
            if (dlg_ptr == null and self.calls.count() >= call.max_dialogs) {
                try proxy.sendResponse(&self.socket, from, resp_buf, 503, "Service Unavailable", req);
                return;
            }
            try self.forwardNewInvite(req, from, contact, arena, resp_buf, fwd_buf);
        } else {
            // Re-INVITEs ride the authenticated dialog, like BYE. Only the two
            // parties may renegotiate: a re-INVITE moves media.
            if (dlg_ptr) |dlg| {
                const state = dlg.call.state;
                if ((state == .established or state == .answered) and dlg.call.isParty(from)) {
                    if (try self.renegotiate(dlg, req, from, resp_buf, fwd_buf)) return;
                }
            }
            // Absorbed silently: re-sending 100 feeds retransmit storms.
            log.debug("absorbed duplicate INVITE {s} branch {s}", .{ req.call_id, req.via_branch });
        }
    }

    /// Forwards a party's re-INVITE or UPDATE, or refuses it with 491 while
    /// the dialog is not ready for one. False if its CSeq is not new.
    fn renegotiate(self: *Pbx, dlg: *call.Dialog, req: msg.Request, from: std.Io.net.IpAddress, resp_buf: []u8, fwd_buf: []u8) !bool {
        const from_callee = !dlg.call.isCaller(from);
        const last = if (from_callee) &dlg.call.callee_cseq else &dlg.call.invite_cseq;
        if (req.cseq_num <= last.*) return false;

        const busy = dlg.call.state != .established or
            (dlg.call.reinvite != null and dlg.call.reinvite.?.outcome == .pending);
        if (busy) {
            last.* = req.cseq_num;
            if (req.method == .INVITE) {
                if (from_callee) {
                    dlg.call.callee_rejected_cseq = req.cseq_num;
                } else {
                    dlg.call.caller_rejected_cseq = req.cseq_num;
                }
            }

            try proxy.sendResponse(&self.socket, from, resp_buf, 491, "Request Pending", req);
            return true;
        }
        self.forwardReinvite(dlg, req.call_id, req, from, from_callee, fwd_buf) catch |err| {
            log.err("forwardReinvite error: {}", .{err});
        };
        return true;
    }

    /// Handles an UPDATE within a dialog; strangers get 481.
    fn onUpdate(self: *Pbx, req: msg.Request, from: std.Io.net.IpAddress, resp_buf: []u8, fwd_buf: []u8) !void {
        const dlg = self.calls.getPtr(req.call_id) orelse
            return proxy.sendResponse(&self.socket, from, resp_buf, 481, "Call Leg Does Not Exist", req);
        if (dlg.call.state == .terminated or !dlg.call.isParty(from)) {
            return proxy.sendResponse(&self.socket, from, resp_buf, 481, "Call Leg Does Not Exist", req);
        }
        if ((req.max_forwards orelse 70) == 0) {
            return proxy.sendResponse(&self.socket, from, resp_buf, 483, "Too Many Hops", req);
        }
        if (try self.renegotiate(dlg, req, from, resp_buf, fwd_buf)) return;

        // A retransmission after the answer: the other side replays it.
        const r = dlg.call.reinvite orelse return;
        const t = dlg.invite_txn orelse return;
        if (r.method == .UPDATE and r.cseq == req.cseq_num and r.outcome != .pending and
            call.addressEqual(from, r.sender) and std.mem.eql(u8, t.id.branch, r.branch))
        {
            try self.socket.sendTo(t.request_buf, t.remote_addr);
        }
    }

    /// Records when the session expires after a 2xx to a refresh request, or
    /// that it no longer does.
    fn refreshSession(self: *Pbx, ctx: *call.Call, resp: msg.Response, timer: ?call.Timer) void {
        const interval_s: ?u32 = if (resp.session_expires) |v|
            proxy.sessionInterval(v)
        else if (timer) |t|
            (if (t.supported) t.interval_s else null)
        else
            null;
        ctx.session_deadline_ms = if (interval_s) |s|
            std.Io.Timestamp.now(self.io, std.Io.Clock.real).toMilliseconds() +
                @as(i64, @max(s, proxy.min_session_interval_s)) * std.time.ms_per_s
        else
            null;
    }

    /// `data`, or a copy asking the request's sender to refresh when it
    /// supports timers and the answering side does not. Lives in `scratch`.
    fn withSessionTimer(self: *Pbx, data: []u8, resp: msg.Response, timer: ?call.Timer) []u8 {
        const t = timer orelse return data;
        if (resp.session_expires != null or !t.supported) return data;
        const buf = self.scratch.allocator().alloc(u8, data.len + 80) catch return data;
        return proxy.addSessionTimer(data, t.interval_s, buf) catch data;
    }

    /// The advertised IPv4 address as written into SDP.
    fn advertisedIp(self: *const Pbx) []const u8 {
        return self.ip_text[0..self.ip_text_len];
    }

    /// Forwards a new INVITE: creates the RTP session, rewrites the SDP into
    /// `arena`, sends 100 and the forward, and records the dialog.
    fn forwardNewInvite(self: *Pbx, req: msg.Request, from: std.Io.net.IpAddress, contact: registrar.Contact, arena: std.mem.Allocator, resp_buf: []u8, fwd_buf: []u8) !void {
        // SDP points at the PBX so media flows through the relay.
        var invite_req = req;
        var timer_buf: [128]u8 = undefined;
        const interval_s = proxy.requestSessionTimer(&invite_req, &timer_buf);
        if (req.content_type) |ct| {
            if (std.mem.eql(u8, ct, "application/sdp") and req.body.len > 0) {
                if (sdp.parseSdp(req.body)) |media| {
                    const session = self.rtp_sessions.createSession(req.call_id, media.port, from, media.payload_type) catch |err| switch (err) {
                        error.NoRelayPorts => {
                            log.warn("INVITE {s} refused: no free relay ports", .{req.request_uri});
                            const refused = try proxy.buildResponse(resp_buf, 503, "Service Unavailable", req, null);
                            try self.socket.sendTo(refused, from);
                            self.cacheResponse(req.via_branch, .INVITE, refused, from);
                            return;
                        },
                        else => return err,
                    };
                    invite_req.body = try sdp.rewriteSdp(req.body, self.advertisedIp(), session.relay_callee_port, arena);
                } else |_| {
                    log.warn("could not parse caller SDP in INVITE", .{});
                }
            }
        }
        // No dialog means nothing would ever tear the session down.
        errdefer self.rtp_sessions.removeSession(req.call_id);

        var branch_buf: [32]u8 = undefined;
        const invite_result = try proxy.handleInvite(invite_req, from, contact, &self.socket, self.pbx_addr, resp_buf, fwd_buf, &branch_buf, self.io);
        const dlg2 = try call.ensureDialog(&self.calls, self.allocator, req.call_id, .{ .caller_addr = from });
        const ctx = &dlg2.call;
        ctx.callee_contact_addr = contact.address;
        // On failure the forward still stands, just untracked.
        const now_ms = std.Io.Timestamp.now(self.io, std.Io.Clock.real).toMilliseconds();
        if (txn.makeTransaction(dlg2.arena.allocator(), now_ms, invite_result.branch, .INVITE, .invite, invite_result.forwarded, contact.address)) |t| {
            dlg2.invite_txn = t;
        } else |err| {
            log.warn("untracked INVITE leg under pressure: {}", .{err});
        }

        const dialog_alloc = dlg2.arena.allocator();
        ctx.invite_branch = dialog_alloc.dupe(u8, invite_result.branch) catch null;
        ctx.caller_via = dialog_alloc.dupe(u8, req.via) catch null;
        ctx.caller_from = dialog_alloc.dupe(u8, req.from) catch null;
        ctx.caller_to = dialog_alloc.dupe(u8, req.to) catch null;
        ctx.invite_cseq = req.cseq_num;
        ctx.invite_timer = if (interval_s) |s| .{ .interval_s = s, .supported = req.timer_supported } else null;
    }

    /// Forwards a re-INVITE or UPDATE to the other side under a fresh branch,
    /// keeping the relay ports. `invite_branch` keeps the original leg.
    fn forwardReinvite(self: *Pbx, dlg: *call.Dialog, call_id: []const u8, req: msg.Request, from: std.Io.net.IpAddress, from_callee: bool, fwd_buf: []u8) !void {
        const call_ctx = &dlg.call;
        const arena = self.scratch.allocator();
        const peer = if (from_callee) call_ctx.caller_addr else call_ctx.callee_contact_addr orelse {
            log.warn("re-INVITE for call with no callee contact", .{});
            return;
        };

        var invite_req = req;
        var timer_buf: [128]u8 = undefined;
        const interval_s = proxy.requestSessionTimer(&invite_req, &timer_buf);
        var offer: ?call.Offer = null;
        if (req.content_type) |ct| {
            if (std.mem.eql(u8, ct, "application/sdp") and req.body.len > 0) {
                if (sdp.parseSdp(req.body)) |media| {
                    // A call that started without SDP gets its session here.
                    const session = if (self.rtp_sessions.getSession(call_id)) |s|
                        s.*
                    else if (!from_callee)
                        self.rtp_sessions.createSession(call_id, media.port, from, media.payload_type) catch |err| {
                            call_ctx.invite_cseq = req.cseq_num;
                            call_ctx.caller_rejected_cseq = req.cseq_num;
                            try proxy.sendResponse(&self.socket, from, fwd_buf, 503, "Service Unavailable", req);
                            return err;
                        }
                    else
                        null;
                    if (session) |s| {
                        offer = .{ .port = media.port, .payload_type = media.payload_type };
                        const relay_port = if (from_callee) s.relay_caller_port else s.relay_callee_port;
                        invite_req.body = try sdp.rewriteSdp(req.body, self.advertisedIp(), relay_port, arena);
                    }
                } else |_| {
                    log.warn("could not parse SDP in re-INVITE", .{});
                }
            }
        }

        var branch_buf: [32]u8 = undefined;
        const branch = proxy.generateBranch(&branch_buf, self.io);
        const forwarded = try proxy.buildForwardedRequest(invite_req, self.pbx_addr, branch, fwd_buf);
        const dialog_alloc = dlg.arena.allocator();
        const pending: call.Reinvite = .{
            .method = req.method,
            .timer = if (interval_s) |s| .{ .interval_s = s, .supported = req.timer_supported } else null,
            .from_callee = from_callee,
            .cseq = req.cseq_num,
            .branch = try dialog_alloc.dupe(u8, branch),
            .sender = from,
            .via = try dialog_alloc.dupe(u8, req.via),
            .from = try dialog_alloc.dupe(u8, req.from),
            .to = try dialog_alloc.dupe(u8, req.to),
            .offer = offer,
        };

        try self.socket.sendTo(forwarded, peer);
        const now_ms = std.Io.Timestamp.now(self.io, std.Io.Clock.real).toMilliseconds();
        dlg.completeInviteTxn(now_ms);
        const txn_type: txn.TransactionType = if (req.method == .INVITE) .invite else .non_invite;
        if (txn.makeTransaction(dialog_alloc, now_ms, branch, req.method, txn_type, forwarded, peer)) |t| {
            dlg.invite_txn = t;
        } else |err| {
            log.warn("untracked {s} leg under pressure: {}", .{ refreshName(req.method), err });
        }

        call_ctx.reinvite = pending;
        call_ctx.last_activity_ms = now_ms;
        if (from_callee) {
            call_ctx.callee_cseq = req.cseq_num;
        } else {
            call_ctx.invite_cseq = req.cseq_num;
        }
        log.info("call {s} {s} forwarded (CSeq {d})", .{ call_id, refreshName(req.method), req.cseq_num });
    }

    fn refreshName(method: msg.Method) []const u8 {
        return if (method == .UPDATE) "UPDATE" else "re-INVITE";
    }

    /// Relays an answer to the pending re-INVITE or UPDATE back to its sender. The relay
    /// takes both media endpoints only once the offer is accepted.
    fn onReinviteResponse(
        self: *Pbx,
        dlg: *call.Dialog,
        r: *call.Reinvite,
        resp: msg.Response,
        data: []u8,
        from: std.Io.net.IpAddress,
        fwd_buf: []u8,
    ) !void {
        switch (msg.ResponseClass.of(resp.status_code)) {
            .provisional => {
                if (r.method == .INVITE) dlg.provisionalInviteTxn(std.Io.Timestamp.now(self.io, std.Io.Clock.real).toMilliseconds());
                if (resp.status_code != 100) try proxy.relayResponse(&self.socket, data, r.sender, fwd_buf);
            },
            .success => {
                if (r.outcome == .pending) {
                    log.info("call {s} {s} answered ({d} {s})", .{ resp.call_id, refreshName(r.method), resp.status_code, resp.reason_phrase });
                    r.outcome = .accepted;
                    self.refreshSession(&dlg.call, resp, r.timer);
                    dlg.call.last_activity_ms = std.Io.Timestamp.now(self.io, std.Io.Clock.real).toMilliseconds();
                    if (r.offer) |offer| self.setMedia(resp.call_id, r.from_callee, r.sender, offer);
                    dlg.completeInviteTxn(std.Io.Timestamp.now(self.io, std.Io.Clock.real).toMilliseconds());
                }

                const answer = self.withSessionTimer(data, resp, r.timer);
                if (self.rtp_sessions.getSession(resp.call_id)) |session| {
                    if (resp.body.len > 0) {
                        const media = try sdp.parseSdp(resp.body);
                        self.setMedia(resp.call_id, !r.from_callee, from, .{ .port = media.port, .payload_type = media.payload_type });
                        const relay_port = if (r.from_callee) session.relay_callee_port else session.relay_caller_port;
                        return proxy.relayAnswer(&self.socket, answer, resp.body, self.advertisedIp(), relay_port, r.sender, self.allocator, fwd_buf);
                    }
                }
                try proxy.relayResponse(&self.socket, answer, r.sender, fwd_buf);
            },
            .redirect, .client_error, .server_error, .global_error => {
                log.info("call {s} {s} rejected ({d} {s}), dialog kept", .{ resp.call_id, refreshName(r.method), resp.status_code, resp.reason_phrase });
                self.failReinvite(dlg, r);
                try proxy.relayResponse(&self.socket, data, r.sender, fwd_buf);
            },
        }
    }

    /// Forwards an ACK to the other side and marks the call established. The
    /// callee may only ACK its own re-INVITE.
    fn onAck(
        self: *Pbx,
        req: msg.Request,
        from: std.Io.net.IpAddress,
        fwd_buf: []u8,
    ) !void {
        if (self.calls.getPtr(req.call_id)) |dlg| {
            const call_ctx = &dlg.call;
            const from_callee = !call_ctx.isCaller(from);
            const own_reinvite = if (call_ctx.reinvite) |r| r.from_callee and r.cseq == req.cseq_num else false;
            if (from_callee and !(call_ctx.isParty(from) and (own_reinvite or req.cseq_num == call_ctx.callee_rejected_cseq))) {
                log.warn("ACK for call {s} from {f} not expected, dropping", .{ req.call_id, from });
                return;
            }

            // ACK for a failed re-INVITE: ours already went to the other side.
            const rejected = if (from_callee) call_ctx.callee_rejected_cseq else call_ctx.caller_rejected_cseq;
            if (rejected != 0 and req.cseq_num == rejected) return;
            if (call_ctx.state == .answered) {
                call_ctx.last_activity_ms = std.Io.Timestamp.now(self.io, std.Io.Clock.real).toMilliseconds();
                call_ctx.state = .established;
                log.info("call {s} established", .{req.call_id});
            }

            const dest_addr = if (from_callee)
                call_ctx.caller_addr
            else
                call_ctx.callee_contact_addr orelse call_ctx.caller_addr;

            var branch_buf: [32]u8 = undefined;
            const branch = proxy.generateBranch(&branch_buf, self.io);
            proxy.handleAck(req, dest_addr, &self.reg, &self.socket, self.pbx_addr, branch, fwd_buf) catch |err| {
                log.err("handleAck error: {}", .{err});
            };
        } else {
            // Forwarding would bounce the ACK back to its sender.
            log.debug("ACK for unknown call {s} from {}, dropping", .{ req.call_id, from });
        }
    }

    /// Forwards a party's BYE and stops media; strangers get 481.
    fn onBye(
        self: *Pbx,
        req: msg.Request,
        from: std.Io.net.IpAddress,
        fwd_buf: []u8,
    ) !void {
        var branch_buf: [32]u8 = undefined;
        const branch = proxy.derivedBranch(&branch_buf, req.call_id, req.via_branch);
        const found = self.calls.getPtr(req.call_id);
        if (found != null and found.?.call.isParty(from)) {
            const dlg = found.?;
            const call_ctx = &dlg.call;
            const dest_addr = if (call_ctx.isCaller(from))
                call_ctx.callee_contact_addr orelse from
            else
                call_ctx.caller_addr;

            call_ctx.state = .terminated;
            log.info("call {s} terminated (BYE)", .{req.call_id});
            if (proxy.handleBye(req, dest_addr, &self.reg, &self.socket, self.pbx_addr, branch, fwd_buf)) |sent_to| {
                call_ctx.bye_peer = sent_to;
            } else |err| {
                log.err("handleBye error: {}", .{err});
            }
            if (call_ctx.bye_deadline_ms == null) {
                call_ctx.bye_deadline_ms = std.Io.Timestamp.now(self.io, std.Io.Clock.real).toMilliseconds() + txn.timer_f_ms;
            }

            dlg.invite_txn = null;
            // The dialog stays until the BYE response, so that it can be routed.
            self.rtp_sessions.removeSession(req.call_id);
        } else {
            proxy.sendResponse(&self.socket, from, fwd_buf, 481, "Call Leg Does Not Exist", req) catch {};
        }
    }

    /// Authenticates a MESSAGE, answers it and forwards it to the target.
    fn onMessage(
        self: *Pbx,
        req: msg.Request,
        from: std.Io.net.IpAddress,
        resp_buf: []u8,
        fwd_buf: []u8,
    ) !void {
        // A retransmit carries a consumed nonce: replay the answer.
        if (self.txn_layer.getTransaction(req.via_branch, .MESSAGE)) |sent| {
            if (sent.response_buf) |cached| return self.socket.sendTo(cached, from);
        }
        const username = self.auth.verifyRequest(req) catch |err| {
            return proxy.sendUnauthorized(&self.socket, from, &self.auth, resp_buf, req, err == error.StaleNonce);
        };
        if (!proxy.isFromUser(req, username)) {
            log.warn("MESSAGE from {s} refused for user {s}", .{ req.from, username });
            return proxy.sendResponse(&self.socket, from, resp_buf, 403, "Forbidden", req);
        }

        var branch_buf: [32]u8 = undefined;
        const branch = proxy.generateBranch(&branch_buf, self.io);
        const response = try proxy.handleMessage(req, from, &self.reg, &self.socket, self.pbx_addr, branch, resp_buf, fwd_buf);
        self.cacheResponse(req.via_branch, .MESSAGE, response, from);
    }

    /// Answers an OPTIONS locally.
    fn onOptions(
        self: *Pbx,
        req: msg.Request,
        from: std.Io.net.IpAddress,
        resp_buf: []u8,
    ) !void {
        try proxy.handleOptions(req, from, &self.reg, &self.socket, resp_buf);
    }

    /// Cancels the caller's unanswered INVITE; otherwise replies 481.
    fn onCancel(
        self: *Pbx,
        req: msg.Request,
        from: std.Io.net.IpAddress,
        resp_buf: []u8,
        fwd_buf: []u8,
    ) !void {
        if (self.calls.getPtr(req.call_id)) |dlg| {
            const call_ctx = &dlg.call;
            // A repeated CANCEL: the first 200 may have been lost.
            if (call_ctx.isCaller(from) and call_ctx.state == .canceling) {
                return proxy.sendResponse(&self.socket, from, resp_buf, 200, "OK", req);
            }
            if (call_ctx.isCaller(from) and (call_ctx.state == .proceeding or call_ctx.state == .ringing)) {
                call_ctx.state = .canceling;
                log.info("call {s} canceling", .{req.call_id});
                const callee = call_ctx.callee_contact_addr orelse {
                    log.warn("CANCEL for call with no callee_contact_addr", .{});
                    proxy.sendResponse(&self.socket, from, resp_buf, 481, "Call Leg Does Not Exist", req) catch {};
                    return;
                };
                const branch = call_ctx.invite_branch orelse {
                    log.warn("CANCEL for call with no stored invite_branch", .{});
                    proxy.sendResponse(&self.socket, from, resp_buf, 481, "Call Leg Does Not Exist", req) catch {};
                    return;
                };
                const forwarded = proxy.handleCancel(req, from, callee, self.pbx_addr, branch, &self.socket, resp_buf, fwd_buf) catch |err| {
                    log.err("handleCancel error: {}", .{err});
                    return;
                };

                const now_ms = std.Io.Timestamp.now(self.io, std.Io.Clock.real).toMilliseconds();
                if (txn.makeTransaction(dlg.arena.allocator(), now_ms, branch, .CANCEL, .non_invite, forwarded, callee)) |t| {
                    dlg.cancel_txn = t;
                } else |err| {
                    log.warn("untracked CANCEL under pressure: {}", .{err});
                }
            } else {
                proxy.sendResponse(&self.socket, from, resp_buf, 481, "Call Leg Does Not Exist", req) catch {};
            }
        } else {
            proxy.sendResponse(&self.socket, from, resp_buf, 481, "Call Leg Does Not Exist", req) catch {};
        }
    }

    /// Returns where to relay an in-dialog response received from `from`:
    /// the other party of the call.
    fn responseDest(call_ctx: *const call.Call, from: std.Io.net.IpAddress) std.Io.net.IpAddress {
        if (call.addressEqual(from, call_ctx.caller_addr)) {
            return call_ctx.callee_contact_addr orelse from;
        }
        return call_ctx.caller_addr;
    }

    /// Forwards a failed INVITE final, caches it for retransmit replay and
    /// removes the dialog. `log_ctx` labels the forwarding error log.
    fn settleFailedInvite(self: *Pbx, dlg: *call.Dialog, resp: msg.Response, data: []u8, from: std.Io.net.IpAddress, dest_addr: std.Io.net.IpAddress, fwd_buf: []u8, comptime log_ctx: []const u8) void {
        proxy.handleResponse(resp, dest_addr, from, &self.socket, data, &self.rtp_sessions, self.advertisedIp(), self.allocator, fwd_buf) catch |err| {
            log.err("handleResponse " ++ log_ctx ++ ": {}", .{err});
        };
        dlg.storeInviteResponse(data) catch |err| {
            log.err("storeInviteResponse failed: {}", .{err});
        };

        dlg.completeInviteTxn(std.Io.Timestamp.now(self.io, std.Io.Clock.real).toMilliseconds());
        // Lets a retransmitted caller INVITE replay instead of re-forwarding.
        if (resp.via_branch2.len > 0) {
            self.cacheResponse(resp.via_branch2, resp.cseq_method, data, dest_addr);
        }
        self.dropCall(resp.call_id);
    }

    /// Handles the initial INVITE's 2xx: records the callee, forwards it and
    /// drops the client transaction. `raced` (lost CANCEL) only affects logs.
    fn answerInvite(self: *Pbx, dlg: *call.Dialog, resp: msg.Response, data: []u8, from: std.Io.net.IpAddress, dest_addr: std.Io.net.IpAddress, fwd_buf: []u8, comptime raced: bool) void {
        const call_ctx = &dlg.call;
        call_ctx.state = .answered;
        // A CANCEL that lost the race has nothing left to cancel.
        dlg.cancel_txn = null;
        call_ctx.last_activity_ms = std.Io.Timestamp.now(self.io, std.Io.Clock.real).toMilliseconds();
        if (raced) {
            log.info("call {s} answered after CANCEL race ({d} {s})", .{ resp.call_id, resp.status_code, resp.reason_phrase });
        } else {
            log.info("call {s} answered ({d} {s})", .{ resp.call_id, resp.status_code, resp.reason_phrase });
        }

        call_ctx.callee_resp_addr = from;
        call_ctx.caller_via = null;
        call_ctx.caller_from = null;
        call_ctx.caller_to = null;
        self.refreshSession(call_ctx, resp, call_ctx.invite_timer);
        const answer = self.withSessionTimer(data, resp, call_ctx.invite_timer);
        proxy.handleResponse(resp, dest_addr, from, &self.socket, answer, &self.rtp_sessions, self.advertisedIp(), self.allocator, fwd_buf) catch |err| {
            if (raced) {
                log.err("handleResponse 2xx race: {}", .{err});
            } else {
                log.err("handleResponse 2xx: {}", .{err});
            }
        };
        dlg.invite_txn = null;
    }

    /// Sends the ACK for a non-2xx INVITE final to `to`.
    fn ackFailedInvite(self: *Pbx, resp: msg.Response, to: std.Io.net.IpAddress, buf: []u8) void {
        const ack = proxy.buildErrorAck(resp, buf) catch |err| {
            log.err("buildErrorAck failed: {}", .{err});
            return;
        };
        self.socket.sendTo(ack, to) catch |err| {
            log.err("send ACK to callee failed: {}", .{err});
        };
    }

    /// Routes a downstream response and updates dialog state. `data` is the
    /// raw datagram `resp` was parsed from.
    fn handleResponse(
        self: *Pbx,
        resp: msg.Response,
        data: []u8,
        from: std.Io.net.IpAddress,
        fwd_buf: []u8,
    ) void {
        // CANCEL and MESSAGE were already answered directly to their sender.
        if (resp.cseq_method == .CANCEL) {
            // Any final answer ends the resending.
            if (resp.status_code >= 200) {
                if (self.calls.getPtr(resp.call_id)) |dlg| {
                    if (dlg.call.expectsResponseFrom(from)) dlg.cancel_txn = null;
                }
            }
            return;
        }
        if (resp.cseq_method == .MESSAGE) {
            log.debug("dropping downstream MESSAGE response {d}", .{resp.status_code});
            return;
        }

        const found = self.calls.getPtr(resp.call_id);
        if (found) |dlg| {
            if (!dlg.call.expectsResponseFrom(from)) {
                log.warn("response for call {s} from stranger {f}, dropping", .{ resp.call_id, from });
                return;
            }
        }
        // ACKed hop by hop, dialog or not.
        if (resp.cseq_method == .INVITE and resp.status_code >= 300) {
            self.ackFailedInvite(resp, from, fwd_buf);
        }
        // Without a dialog there is nowhere to relay it.
        if (found) |dlg| {
            const call_ctx = &dlg.call;
            const dest_addr = call_ctx.caller_addr;
            if (resp.cseq_method == .INVITE or resp.cseq_method == .UPDATE) {
                if (call_ctx.reinvite) |*r| {
                    if (std.mem.eql(u8, r.branch, resp.via_branch)) {
                        self.onReinviteResponse(dlg, r, resp, data, from, fwd_buf) catch |err| {
                            log.err("{s} response error: {}", .{ refreshName(r.method), err });
                        };
                        return;
                    }
                }
            }
            // A stale UPDATE answer must not end or change the call.
            if (resp.cseq_method == .UPDATE) return;
            switch (msg.ResponseClass.of(resp.status_code)) {
                .provisional => {
                    if (resp.cseq_method == .INVITE and resp.cseq_num == call_ctx.invite_cseq) {
                        dlg.provisionalInviteTxn(std.Io.Timestamp.now(self.io, std.Io.Clock.real).toMilliseconds());
                    }
                    if (resp.status_code == 100) {
                        // The PBX already sent its own 100 Trying.
                    } else {
                        if (call_ctx.state == .proceeding or call_ctx.state == .ringing) {
                            call_ctx.state = .ringing;
                            call_ctx.callee_resp_addr = from;
                            proxy.handleResponse(resp, dest_addr, from, &self.socket, data, &self.rtp_sessions, self.advertisedIp(), self.allocator, fwd_buf) catch |err| {
                                log.err("handleResponse 1xx: {}", .{err});
                            };
                        }
                    }
                },
                .success => {
                    if (resp.cseq_method == .INVITE) {
                        if (call_ctx.state == .proceeding or call_ctx.state == .ringing) {
                            self.answerInvite(dlg, resp, data, from, dest_addr, fwd_buf, false);
                        } else if (call_ctx.state == .canceling) {
                            self.answerInvite(dlg, resp, data, from, dest_addr, fwd_buf, true);
                        } else if (call_ctx.state == .answered or call_ctx.state == .established) {
                            // Retransmitted 2xx: the caller may have lost the first.
                            const answer = self.withSessionTimer(data, resp, call_ctx.invite_timer);
                            proxy.handleResponse(resp, dest_addr, from, &self.socket, answer, &self.rtp_sessions, self.advertisedIp(), self.allocator, fwd_buf) catch |err| {
                                log.err("handleResponse 2xx retransmit: {}", .{err});
                            };
                        }
                    } else {
                        // Not dest_addr: the callee may have sent the request.
                        const peer_addr = responseDest(call_ctx, from);
                        proxy.handleResponse(resp, peer_addr, from, &self.socket, data, &self.rtp_sessions, self.advertisedIp(), self.allocator, fwd_buf) catch |err| {
                            log.err("handleResponse non-invite: {}", .{err});
                        };
                        if (call_ctx.state == .terminated) {
                            log.info("call {s} removed on BYE response", .{resp.call_id});
                            self.dropCall(resp.call_id);
                        }
                    }
                },
                .redirect, .client_error, .server_error, .global_error => {
                    // A stale failure must not end an established call.
                    if (resp.cseq_method == .INVITE and call_ctx.state == .established) return;
                    if (resp.status_code == 487 and call_ctx.state == .canceling) {
                        call_ctx.state = .terminated;
                        log.info("call {s} terminated (487)", .{resp.call_id});
                        self.settleFailedInvite(dlg, resp, data, from, dest_addr, fwd_buf, "487");
                    } else if (call_ctx.state != .terminated) {
                        call_ctx.state = .terminated;
                        log.info("call {s} terminated ({d} {s})", .{ resp.call_id, resp.status_code, resp.reason_phrase });
                        self.settleFailedInvite(dlg, resp, data, from, dest_addr, fwd_buf, "final");
                    } else if (resp.cseq_method != .INVITE) {
                        // A rejected BYE: relay and remove the dialog, or it leaks.
                        // Never cached as an INVITE response.
                        log.info("call {s} torn down on BYE final ({d} {s})", .{ resp.call_id, resp.status_code, resp.reason_phrase });
                        proxy.handleResponse(resp, responseDest(call_ctx, from), from, &self.socket, data, &self.rtp_sessions, self.advertisedIp(), self.allocator, fwd_buf) catch |err| {
                            log.err("handleResponse post-teardown: {}", .{err});
                        };
                        self.dropCall(resp.call_id);
                    }
                },
            }
        }
    }
};

test {
    std.testing.refAllDecls(@This());
}

/// Ephemeral-port server with the test accounts.
fn testServer(allocator: std.mem.Allocator) !Pbx {
    return testServerWith(allocator, .{ .port = 0 });
}

fn testServerWith(allocator: std.mem.Allocator, config: Config) !Pbx {
    var server = try Pbx.init(allocator, std.testing.io, config);
    errdefer server.deinit();
    try server.auth.addUser("alice", "alicepass");
    try server.auth.addUser("bob", "bobpass");
    return server;
}

test "e2e INVITE with no free relay port gets 503 and leaves no state" {
    var p: Peers = undefined;
    try p.init("c-ports");
    defer p.deinit();

    // Occupy every pair the next session would try.
    var blockers: [100]?transport.UdpSocket = @splat(null);
    defer for (&blockers) |*slot| {
        if (slot.*) |*sock| sock.deinit();
    };
    const first = p.server.rtp_sessions.next_port;
    for (&blockers, 0..) |*slot, i| {
        slot.* = try transport.UdpSocket.init(std.testing.io, first + @as(u16, @intCast(4 * i)));
    }

    try inviteHandshake(&p.server, "c-full", "z9hG4bKfull", p.alice_addr, true, &p.resp_buf, &p.fwd_buf);
    try std.testing.expect(std.mem.startsWith(u8, try p.atAlice(), "SIP/2.0 503 "));
    try std.testing.expect(!p.server.calls.contains("c-full"));
    try std.testing.expect(p.server.rtp_sessions.getSession("c-full") == null);
    try Peers.expectSilence(&p.bob);
}

test "advertised address appears in Via, Record-Route and both SDPs" {
    var server = try testServerWith(std.testing.allocator, .{ .port = 0, .advertise = .{ 10, 1, 2, 3 } });
    defer server.deinit();

    var alice = try transport.UdpSocket.init(std.testing.io, 0);
    defer alice.deinit();
    var bob = try transport.UdpSocket.init(std.testing.io, 0);
    defer bob.deinit();
    const alice_addr = std.Io.net.IpAddress{ .ip4 = std.Io.net.Ip4Address.loopback(alice.socket.address.ip4.port) };
    const bob_addr = std.Io.net.IpAddress{ .ip4 = std.Io.net.Ip4Address.loopback(bob.socket.address.ip4.port) };

    var resp_buf: [4096]u8 = undefined;
    var fwd_buf: [4096]u8 = undefined;
    var recv_buf: [4096]u8 = undefined;
    try server.reg.register("sip:bob@127.0.0.1:5060", bob_addr, 3600, "bobreg", 1);
    try inviteHandshake(&server, "adv-1", "z9hG4bKadv", alice_addr, true, &resp_buf, &fwd_buf);

    const invite = (try bob.recvFromTimeout(&recv_buf, transport.timeoutMs(2000))).data;
    try std.testing.expect(std.mem.find(u8, invite, "Via: SIP/2.0/UDP 10.1.2.3:0;branch=") != null);
    try std.testing.expect(std.mem.find(u8, invite, "Record-Route: <sip:10.1.2.3:0;lr>\r\n") != null);
    try std.testing.expect(std.mem.find(u8, invite, "c=IN IP4 10.1.2.3\r\n") != null);

    _ = try alice.recvFromTimeout(&recv_buf, transport.timeoutMs(2000)); // 100 Trying
    const sdp_body = "v=0\r\nc=IN IP4 127.0.0.1\r\nm=audio 4000 RTP/AVP 0\r\n";
    var raw: [1024]u8 = undefined;
    try deliverResponse(&server, try std.fmt.bufPrint(&raw, "SIP/2.0 200 OK\r\n" ++
        "Via: SIP/2.0/UDP 10.1.2.3:0;branch=z9hG4bKx\r\n" ++
        "Via: SIP/2.0/UDP 127.0.0.1:5060;branch=z9hG4bKadv\r\n" ++
        "From: <sip:alice@127.0.0.1:5060>;tag=aliceTag\r\n" ++
        "To: <sip:bob@127.0.0.1:5060>;tag=bobTag\r\n" ++
        "Call-ID: adv-1\r\n" ++
        "CSeq: 1 INVITE\r\n" ++
        "Content-Type: application/sdp\r\n" ++
        "Content-Length: {d}\r\n\r\n{s}", .{ sdp_body.len, sdp_body }), bob_addr, &fwd_buf);
    const ok = (try alice.recvFromTimeout(&recv_buf, transport.timeoutMs(2000))).data;
    try std.testing.expect(std.mem.find(u8, ok, "c=IN IP4 10.1.2.3\r\n") != null);
}

/// Alice's socketless peer address. These ports must avoid those in
/// conftest.py: tests send real UDP, and sipp aborts on stray datagrams.
const test_alice_addr = std.Io.net.IpAddress{ .ip4 = std.Io.net.Ip4Address{ .bytes = .{ 127, 0, 0, 1 }, .port = 5090 } };

/// Bob's socketless peer address.
const test_bob_addr = std.Io.net.IpAddress{ .ip4 = std.Io.net.Ip4Address{ .bytes = .{ 127, 0, 0, 1 }, .port = 5092 } };

/// Parses a request; its slices borrow `raw`.
fn parseRequest(raw: []const u8) !msg.Request {
    return (try parser.parse(raw)).request;
}

/// Parses a response; its slices borrow `raw`.
fn parseResponse(raw: []const u8) !msg.Response {
    return (try parser.parse(raw)).response;
}

/// Sends a bare REGISTER, then an authenticated retry. Non-seeded users
/// must be added with `server.auth.addUser` first.
fn registerHandshake(
    server: *Pbx,
    name: []const u8,
    password: []const u8,
    from: std.Io.net.IpAddress,
    resp_buf: []u8,
    call_id: []const u8,
    cseq: u32,
    expires: u32,
) !void {
    var raw_buf: [2048]u8 = undefined;
    const template = "REGISTER sip:{s}@127.0.0.1:5060 SIP/2.0\r\n" ++
        "Via: SIP/2.0/UDP 127.0.0.1:5060;branch=z9hG4bKreg{s}\r\n" ++
        "From: <sip:{s}@127.0.0.1:5060>;tag=tag{s}\r\n" ++
        "To: <sip:{s}@127.0.0.1:5060>\r\n" ++
        "Call-ID: {s}\r\n" ++
        "CSeq: {d} REGISTER\r\n" ++
        "Contact: <sip:{s}@127.0.0.1>\r\n" ++
        "{s}" ++
        "Expires: {d}\r\n" ++
        "Content-Length: 0\r\n" ++
        "\r\n";
    const bare = std.fmt.bufPrint(&raw_buf, template, .{ name, name, name, name, name, call_id, cseq, name, "", expires }) catch unreachable;
    try server.onRegister(try parseRequest(bare), from, resp_buf);
    const nonce = try server.auth.issueNonce();
    var uri_buf: [64]u8 = undefined;
    const uri = std.fmt.bufPrint(&uri_buf, "sip:{s}@127.0.0.1:5060", .{name}) catch unreachable;
    const header = try auth.clientResponse(server.allocator, name, password, nonce[0..], "REGISTER", uri);
    defer server.allocator.free(header);
    var auth_line_buf: [512]u8 = undefined;
    const auth_line = std.fmt.bufPrint(&auth_line_buf, "Authorization: {s}\r\n", .{header}) catch unreachable;
    const raw = std.fmt.bufPrint(&raw_buf, template, .{ name, name, name, name, name, call_id, cseq, name, auth_line, expires }) catch unreachable;
    try server.onRegister(try parseRequest(raw), from, resp_buf);
}

/// Returns the password of seeded user `name` (alice or bob).
fn testPassword(name: []const u8) []const u8 {
    if (std.mem.eql(u8, name, "alice")) return "alicepass";
    if (std.mem.eql(u8, name, "bob")) return "bobpass";
    unreachable;
}

/// Registers a seeded user at `from` for an hour.
fn registerUser(pbx: *Pbx, name: []const u8, from: std.Io.net.IpAddress, resp_buf: []u8) !void {
    var call_id_buf: [64]u8 = undefined;
    const call_id = std.fmt.bufPrint(&call_id_buf, "{s}reg@127.0.0.1", .{name}) catch unreachable;
    try registerHandshake(pbx, name, testPassword(name), from, resp_buf, call_id, 1, 3600);
}

/// Dispatches an authenticated INVITE from alice to bob, skipping the 401
/// round trip. The SDP body is included only if `with_sdp`.
fn inviteHandshake(pbx: *Pbx, call_id: []const u8, branch: []const u8, from: std.Io.net.IpAddress, with_sdp: bool, resp_buf: []u8, fwd_buf: []u8) !void {
    const sdp_body =
        "v=0\r\n" ++
        "o=alice 123456 789 IN IP4 127.0.0.1\r\n" ++
        "s=Session\r\n" ++
        "c=IN IP4 127.0.0.1\r\n" ++
        "m=audio 20000 RTP/AVP 0\r\n";

    const nonce = try pbx.auth.issueNonce();
    const header = try auth.clientResponse(pbx.allocator, "alice", "alicepass", nonce[0..], "INVITE", "sip:bob@127.0.0.1:5060");
    defer pbx.allocator.free(header);
    var auth_line_buf: [512]u8 = undefined;
    const auth_line = std.fmt.bufPrint(&auth_line_buf, "Authorization: {s}\r\n", .{header}) catch unreachable;
    var raw_buf: [2048]u8 = undefined;
    const raw = std.fmt.bufPrint(&raw_buf, "INVITE sip:bob@127.0.0.1:5060 SIP/2.0\r\n" ++
        "Via: SIP/2.0/UDP 127.0.0.1:5060;branch={s}\r\n" ++
        "From: <sip:alice@127.0.0.1:5060>;tag=aliceTag\r\n" ++
        "To: <sip:bob@127.0.0.1:5060>\r\n" ++
        "Call-ID: {s}\r\n" ++
        "CSeq: 1 INVITE\r\n" ++
        "Contact: <sip:alice@127.0.0.1>\r\n" ++
        "{s}" ++
        "Content-Type: application/sdp\r\n" ++
        "Content-Length: {d}\r\n" ++
        "\r\n" ++
        "{s}", .{ branch, call_id, auth_line, sdp_body.len, if (with_sdp) sdp_body else "" }) catch unreachable;

    const req = try parseRequest(raw);
    try pbx.onInvite(req, from, resp_buf, fwd_buf);
}

/// Parses a copy of `raw` (at most 1024 bytes) and dispatches it from `from`.
fn deliverResponse(pbx: *Pbx, raw: []const u8, from: std.Io.net.IpAddress, fwd_buf: []u8) !void {
    var data_buf: [1024]u8 = undefined;
    @memcpy(data_buf[0..raw.len], raw);
    const data = data_buf[0..raw.len];
    const resp = try parseResponse(data);
    pbx.handleResponse(resp, data, from, fwd_buf);
}

test "e2e full call flow REGISTER INVITE 180 200 ACK BYE" {
    var server = try testServer(std.testing.allocator);
    defer server.deinit();

    var resp_buf: [4096]u8 = undefined;
    var fwd_buf: [4096]u8 = undefined;

    try registerUser(&server, "alice", test_alice_addr, &resp_buf);
    try std.testing.expect(server.reg.lookup("sip:alice") != null);
    try std.testing.expect(server.reg.lookup("sip:alice@127.0.0.1:5060") != null);

    try registerUser(&server, "bob", test_bob_addr, &resp_buf);
    try std.testing.expect(server.reg.lookup("sip:bob") != null);

    const call_id = "call-1";
    try inviteHandshake(&server, call_id, "z9hG4bKinv1", test_alice_addr, false, &resp_buf, &fwd_buf);
    const call_ctx = server.calls.get(call_id).?.call;
    try std.testing.expect(call_ctx.state == .proceeding);
    try std.testing.expectEqual(test_bob_addr, call_ctx.callee_contact_addr.?);

    try deliverResponse(&server, "SIP/2.0 180 Ringing\r\n" ++
        "Via: SIP/2.0/UDP 127.0.0.1:5060;branch=z9hG4bKinv1\r\n" ++
        "From: <sip:alice@127.0.0.1:5060>;tag=aliceTag\r\n" ++
        "To: <sip:bob@127.0.0.1:5060>;tag=bobTag\r\n" ++
        "Call-ID: call-1\r\n" ++
        "CSeq: 1 INVITE\r\n" ++
        "Content-Length: 0\r\n" ++
        "\r\n", test_bob_addr, &fwd_buf);
    try std.testing.expect(server.calls.get(call_id).?.call.state == .ringing);

    try deliverResponse(&server, "SIP/2.0 200 OK\r\n" ++
        "Via: SIP/2.0/UDP 127.0.0.1:5060;branch=z9hG4bKinv1\r\n" ++
        "From: <sip:alice@127.0.0.1:5060>;tag=aliceTag\r\n" ++
        "To: <sip:bob@127.0.0.1:5060>;tag=bobTag\r\n" ++
        "Call-ID: call-1\r\n" ++
        "CSeq: 1 INVITE\r\n" ++
        "Content-Length: 0\r\n" ++
        "\r\n", test_bob_addr, &fwd_buf);
    try std.testing.expect(server.calls.get(call_id).?.call.state == .answered);

    const ack_req = try parseRequest("ACK sip:bob@127.0.0.1:5060 SIP/2.0\r\n" ++
        "Via: SIP/2.0/UDP 127.0.0.1:5060;branch=z9hG4bKack1\r\n" ++
        "From: <sip:alice@127.0.0.1:5060>;tag=aliceTag\r\n" ++
        "To: <sip:bob@127.0.0.1:5060>;tag=bobTag\r\n" ++
        "Call-ID: call-1\r\n" ++
        "CSeq: 1 ACK\r\n" ++
        "Content-Length: 0\r\n" ++
        "\r\n");
    try server.onAck(ack_req, test_alice_addr, &fwd_buf);
    try std.testing.expect(server.calls.get(call_id).?.call.state == .established);

    const bye_req = try parseRequest("BYE sip:bob@127.0.0.1:5060 SIP/2.0\r\n" ++
        "Via: SIP/2.0/UDP 127.0.0.1:5060;branch=z9hG4bKbye1\r\n" ++
        "From: <sip:alice@127.0.0.1:5060>;tag=aliceTag\r\n" ++
        "To: <sip:bob@127.0.0.1:5060>;tag=bobTag\r\n" ++
        "Call-ID: call-1\r\n" ++
        "CSeq: 2 BYE\r\n" ++
        "Content-Length: 0\r\n" ++
        "\r\n");
    try server.onBye(bye_req, test_alice_addr, &fwd_buf);
    try std.testing.expect(server.calls.get(call_id).?.call.state == .terminated);

    try deliverResponse(&server, "SIP/2.0 200 OK\r\n" ++
        "Via: SIP/2.0/UDP 127.0.0.1:5060;branch=z9hG4bKbye1resp\r\n" ++
        "From: <sip:alice@127.0.0.1:5060>;tag=aliceTag\r\n" ++
        "To: <sip:bob@127.0.0.1:5060>;tag=bobTag\r\n" ++
        "Call-ID: call-1\r\n" ++
        "CSeq: 2 BYE\r\n" ++
        "Content-Length: 0\r\n" ++
        "\r\n", test_bob_addr, &fwd_buf);
    try std.testing.expect(server.calls.get(call_id) == null);
}

test "e2e authed INVITE unknown user 404 and retransmission cache" {
    var server = try testServer(std.testing.allocator);
    defer server.deinit();

    var resp_buf: [4096]u8 = undefined;
    var fwd_buf: [4096]u8 = undefined;
    try registerUser(&server, "alice", test_alice_addr, &resp_buf);

    const nonce = try server.auth.issueNonce();
    const header = try auth.clientResponse(server.allocator, "alice", "alicepass", nonce[0..], "INVITE", "sip:nobody@127.0.0.1:5060");
    defer server.allocator.free(header);
    var auth_line_buf: [512]u8 = undefined;
    const auth_line = std.fmt.bufPrint(&auth_line_buf, "Authorization: {s}\r\n", .{header}) catch unreachable;
    var raw_buf: [2048]u8 = undefined;
    const raw = std.fmt.bufPrint(&raw_buf, "INVITE sip:nobody@127.0.0.1:5060 SIP/2.0\r\n" ++
        "Via: SIP/2.0/UDP 127.0.0.1:5060;branch=z9hG4bK404\r\n" ++
        "From: <sip:alice@127.0.0.1:5060>;tag=aliceTag\r\n" ++
        "To: <sip:nobody@127.0.0.1:5060>\r\n" ++
        "Call-ID: call-404@127.0.0.1\r\n" ++
        "CSeq: 1 INVITE\r\n" ++
        "Contact: <sip:alice@127.0.0.1>\r\n" ++
        "{s}" ++
        "Content-Length: 0\r\n" ++
        "\r\n", .{auth_line}) catch unreachable;
    const req = try parseRequest(raw);
    try server.onInvite(req, test_alice_addr, &resp_buf, &fwd_buf);
    try std.testing.expect(server.calls.get("call-404@127.0.0.1") == null);
    const cached_txn = server.txn_layer.getTransaction("z9hG4bK404", .INVITE).?;
    try std.testing.expect(cached_txn.response_buf != null);

    // A retransmission replays the cache.
    try server.onInvite(req, test_alice_addr, &resp_buf, &fwd_buf);
    try std.testing.expect(server.calls.get("call-404@127.0.0.1") == null);
}

test "e2e bare INVITE is challenged before lookup" {
    var server = try testServer(std.testing.allocator);
    defer server.deinit();

    var resp_buf: [4096]u8 = undefined;
    var fwd_buf: [4096]u8 = undefined;
    try registerUser(&server, "alice", test_alice_addr, &resp_buf);
    try registerUser(&server, "bob", test_bob_addr, &resp_buf);

    const req = try parseRequest("INVITE sip:bob@127.0.0.1:5060 SIP/2.0\r\n" ++
        "Via: SIP/2.0/UDP 127.0.0.1:5060;branch=z9hG4bKbare401\r\n" ++
        "From: <sip:alice@127.0.0.1:5060>;tag=aliceTag\r\n" ++
        "To: <sip:bob@127.0.0.1:5060>\r\n" ++
        "Call-ID: call-bare401\r\n" ++
        "CSeq: 1 INVITE\r\n" ++
        "Contact: <sip:alice@127.0.0.1>\r\n" ++
        "Content-Length: 0\r\n" ++
        "\r\n");
    try server.onInvite(req, test_alice_addr, &resp_buf, &fwd_buf);
    try std.testing.expect(server.calls.get("call-bare401") == null);
    try std.testing.expect(server.txn_layer.getTransaction("z9hG4bKbare401", .INVITE) == null);
}

test "e2e INVITE with wrong password is challenged, not forwarded" {
    var server = try testServer(std.testing.allocator);
    defer server.deinit();

    var resp_buf: [4096]u8 = undefined;
    var fwd_buf: [4096]u8 = undefined;
    try registerUser(&server, "alice", test_alice_addr, &resp_buf);
    try registerUser(&server, "bob", test_bob_addr, &resp_buf);

    const nonce = try server.auth.issueNonce();
    const header = try auth.clientResponse(server.allocator, "alice", "wrongpass", nonce[0..], "INVITE", "sip:bob@127.0.0.1:5060");
    defer server.allocator.free(header);
    var auth_line_buf: [512]u8 = undefined;
    const auth_line = std.fmt.bufPrint(&auth_line_buf, "Authorization: {s}\r\n", .{header}) catch unreachable;
    var raw_buf: [2048]u8 = undefined;
    const raw = std.fmt.bufPrint(&raw_buf, "INVITE sip:bob@127.0.0.1:5060 SIP/2.0\r\n" ++
        "Via: SIP/2.0/UDP 127.0.0.1:5060;branch=z9hG4bKbadpass\r\n" ++
        "From: <sip:alice@127.0.0.1:5060>;tag=aliceTag\r\n" ++
        "To: <sip:bob@127.0.0.1:5060>\r\n" ++
        "Call-ID: call-badpass\r\n" ++
        "CSeq: 1 INVITE\r\n" ++
        "Contact: <sip:alice@127.0.0.1>\r\n" ++
        "{s}" ++
        "Content-Length: 0\r\n" ++
        "\r\n", .{auth_line}) catch unreachable;
    try server.onInvite(try parseRequest(raw), test_alice_addr, &resp_buf, &fwd_buf);
    try std.testing.expect(server.calls.get("call-badpass") == null);
}

test "e2e INVITE unknown user is challenged, never 404" {
    var server = try testServer(std.testing.allocator);
    defer server.deinit();

    var resp_buf: [4096]u8 = undefined;
    var fwd_buf: [4096]u8 = undefined;

    // "nobody" has no account; a 401 rather than 404 hides that.
    const req = try parseRequest("INVITE sip:nobody@127.0.0.1:5060 SIP/2.0\r\n" ++
        "Via: SIP/2.0/UDP 127.0.0.1:5060;branch=z9hG4bKunk401\r\n" ++
        "From: <sip:nobody@127.0.0.1:5060>;tag=nobodyTag\r\n" ++
        "To: <sip:nobody@127.0.0.1:5060>\r\n" ++
        "Call-ID: call-unk401\r\n" ++
        "CSeq: 1 INVITE\r\n" ++
        "Contact: <sip:nobody@127.0.0.1>\r\n" ++
        "Content-Length: 0\r\n" ++
        "\r\n");
    try server.onInvite(req, test_alice_addr, &resp_buf, &fwd_buf);
    try std.testing.expect(server.calls.get("call-unk401") == null);
    try std.testing.expect(server.txn_layer.getTransaction("z9hG4bKunk401", .INVITE) == null);
}

test "e2e authed INVITE duplicate absorbs without re-forward" {
    var server = try testServer(std.testing.allocator);
    defer server.deinit();

    var bob_sock = try transport.UdpSocket.init(std.testing.io, 0);
    defer bob_sock.deinit();
    const bob_addr = std.Io.net.IpAddress{ .ip4 = std.Io.net.Ip4Address.loopback(bob_sock.socket.address.ip4.port) };

    var resp_buf: [4096]u8 = undefined;
    var fwd_buf: [4096]u8 = undefined;
    try registerUser(&server, "alice", test_alice_addr, &resp_buf);
    try registerHandshake(&server, "bob", "bobpass", bob_addr, &resp_buf, "bobreg@127.0.0.1", 1, 3600);
    {
        var drain_buf: [1024]u8 = undefined;
        _ = try bob_sock.recvFromTimeout(&drain_buf, transport.timeoutMs(2000));
        _ = try bob_sock.recvFromTimeout(&drain_buf, transport.timeoutMs(2000));
    }

    const call_id = "call-dupauth";
    try inviteHandshake(&server, call_id, "z9hG4bKdupauth", test_alice_addr, false, &resp_buf, &fwd_buf);
    {
        var drain_buf: [2048]u8 = undefined;
        const fwd = try bob_sock.recvFromTimeout(&drain_buf, transport.timeoutMs(2000));
        try std.testing.expect(std.mem.find(u8, fwd.data, "INVITE sip:bob@") != null);
    }
    const dup = try parseRequest("INVITE sip:bob@127.0.0.1:5060 SIP/2.0\r\n" ++
        "Via: SIP/2.0/UDP 127.0.0.1:5060;branch=z9hG4bKdupauth\r\n" ++
        "From: <sip:alice@127.0.0.1:5060>;tag=aliceTag\r\n" ++
        "To: <sip:bob@127.0.0.1:5060>\r\n" ++
        "Call-ID: call-dupauth\r\n" ++
        "CSeq: 1 INVITE\r\n" ++
        "Contact: <sip:alice@127.0.0.1>\r\n" ++
        "Authorization: Digest username=\"alice\", response=\"junk\"\r\n" ++
        "Content-Length: 0\r\n" ++
        "\r\n");
    try server.onInvite(dup, test_alice_addr, &resp_buf, &fwd_buf);

    {
        var quiet_buf: [2048]u8 = undefined;
        const res = bob_sock.recvFromTimeout(&quiet_buf, transport.timeoutMs(300));
        try std.testing.expectError(error.Timeout, res);
    }
    try std.testing.expect(server.calls.get(call_id) != null);
}

test "e2e CANCEL then 2xx race goes to answered" {
    var server = try testServer(std.testing.allocator);
    defer server.deinit();

    var resp_buf: [4096]u8 = undefined;
    var fwd_buf: [4096]u8 = undefined;
    try registerUser(&server, "alice", test_alice_addr, &resp_buf);
    try registerUser(&server, "bob", test_bob_addr, &resp_buf);

    const call_id = "call-race";
    try inviteHandshake(&server, call_id, "z9hG4bKrace", test_alice_addr, false, &resp_buf, &fwd_buf);
    try std.testing.expect(server.calls.get(call_id).?.call.state == .proceeding);

    const cancel_req = try parseRequest("CANCEL sip:bob@127.0.0.1:5060 SIP/2.0\r\n" ++
        "Via: SIP/2.0/UDP 127.0.0.1:5060;branch=z9hG4bKcancel\r\n" ++
        "From: <sip:alice@127.0.0.1:5060>;tag=aliceTag\r\n" ++
        "To: <sip:bob@127.0.0.1:5060>\r\n" ++
        "Call-ID: call-race\r\n" ++
        "CSeq: 1 CANCEL\r\n" ++
        "Content-Length: 0\r\n" ++
        "\r\n");
    try server.onCancel(cancel_req, test_alice_addr, &resp_buf, &fwd_buf);
    try std.testing.expect(server.calls.get(call_id).?.call.state == .canceling);

    try deliverResponse(&server, "SIP/2.0 200 OK\r\n" ++
        "Via: SIP/2.0/UDP 127.0.0.1:5060;branch=z9hG4bKrace\r\n" ++
        "From: <sip:alice@127.0.0.1:5060>;tag=aliceTag\r\n" ++
        "To: <sip:bob@127.0.0.1:5060>;tag=bobTag\r\n" ++
        "Call-ID: call-race\r\n" ++
        "CSeq: 1 INVITE\r\n" ++
        "Content-Length: 0\r\n" ++
        "\r\n", test_bob_addr, &fwd_buf);
    try std.testing.expect(server.calls.get(call_id).?.call.state == .answered);
}

test "e2e CANCEL then 487 terminates and removes call" {
    var server = try testServer(std.testing.allocator);
    defer server.deinit();

    var resp_buf: [4096]u8 = undefined;
    var fwd_buf: [4096]u8 = undefined;
    try registerUser(&server, "alice", test_alice_addr, &resp_buf);
    try registerUser(&server, "bob", test_bob_addr, &resp_buf);

    const call_id = "call-487";
    try inviteHandshake(&server, call_id, "z9hG4bK487", test_alice_addr, false, &resp_buf, &fwd_buf);

    const cancel_req = try parseRequest("CANCEL sip:bob@127.0.0.1:5060 SIP/2.0\r\n" ++
        "Via: SIP/2.0/UDP 127.0.0.1:5060;branch=z9hG4bKcancel2\r\n" ++
        "From: <sip:alice@127.0.0.1:5060>;tag=aliceTag\r\n" ++
        "To: <sip:bob@127.0.0.1:5060>\r\n" ++
        "Call-ID: call-487\r\n" ++
        "CSeq: 1 CANCEL\r\n" ++
        "Content-Length: 0\r\n" ++
        "\r\n");
    try server.onCancel(cancel_req, test_alice_addr, &resp_buf, &fwd_buf);
    try std.testing.expect(server.calls.get(call_id).?.call.state == .canceling);

    try deliverResponse(&server, "SIP/2.0 487 Request Terminated\r\n" ++
        "Via: SIP/2.0/UDP 127.0.0.1:5060;branch=z9hG4bK487\r\n" ++
        "From: <sip:alice@127.0.0.1:5060>;tag=aliceTag\r\n" ++
        "To: <sip:bob@127.0.0.1:5060>;tag=bobTag\r\n" ++
        "Call-ID: call-487\r\n" ++
        "CSeq: 1 INVITE\r\n" ++
        "Content-Length: 0\r\n" ++
        "\r\n", test_bob_addr, &fwd_buf);
    try std.testing.expect(server.calls.get(call_id) == null);
}

test "e2e registration expiry with short TTL" {
    var server = try testServer(std.testing.allocator);
    defer server.deinit();
    try server.auth.addUser("short", "shortpass");

    var resp_buf: [4096]u8 = undefined;
    try registerHandshake(&server, "short", "shortpass", test_alice_addr, &resp_buf, "shortreg@127.0.0.1", 1, 1);
    try std.testing.expect(server.reg.lookup("sip:short") != null);

    std.Io.sleep(std.testing.io, std.Io.Duration.fromMilliseconds(2000), .real) catch unreachable;
    try std.testing.expect(server.reg.lookup("sip:short") == null);
}

test "e2e RTP session holds its relay ports from INVITE to BYE" {
    var server = try testServer(std.testing.allocator);
    defer server.deinit();

    var resp_buf: [4096]u8 = undefined;
    var fwd_buf: [4096]u8 = undefined;
    try registerUser(&server, "alice", test_alice_addr, &resp_buf);
    try registerUser(&server, "bob", test_bob_addr, &resp_buf);

    const call_id = "call-rtp";
    try inviteHandshake(&server, call_id, "z9hG4bKrtp", test_alice_addr, true, &resp_buf, &fwd_buf);

    const session = server.rtp_sessions.getSession(call_id).?;
    try std.testing.expectEqual(@as(u16, 20000), session.caller_rtp_port);
    try std.testing.expectEqual(@as(u7, 0), session.caller_payload_type);
    try std.testing.expectError(error.SocketBindFailed, transport.UdpSocket.init(std.testing.io, session.relay_caller_port));
    try std.testing.expectError(error.SocketBindFailed, transport.UdpSocket.init(std.testing.io, session.relay_callee_port));

    try deliverResponse(&server, "SIP/2.0 200 OK\r\n" ++
        "Via: SIP/2.0/UDP 127.0.0.1:5060;branch=z9hG4bKrtp\r\n" ++
        "From: <sip:alice@127.0.0.1:5060>;tag=aliceTag\r\n" ++
        "To: <sip:bob@127.0.0.1:5060>;tag=bobTag\r\n" ++
        "Call-ID: call-rtp\r\n" ++
        "CSeq: 1 INVITE\r\n" ++
        "Contact: <sip:bob@127.0.0.1>\r\n" ++
        "Content-Type: application/sdp\r\n" ++
        "Content-Length: 82\r\n" ++
        "\r\n" ++
        "v=0\r\n" ++
        "o=bob 123456 789 IN IP4 127.0.0.1\r\n" ++
        "s=Session\r\n" ++
        "c=IN IP4 127.0.0.1\r\n" ++
        "m=audio 4000 RTP/AVP 0\r\n", test_bob_addr, &fwd_buf);
    try std.testing.expectEqual(test_bob_addr, session.callee_ip);
    try std.testing.expectEqual(@as(u16, 4000), session.callee_rtp_port);
    try std.testing.expectEqual(@as(u7, 0), session.callee_payload_type);

    const ack_req = try parseRequest("ACK sip:bob@127.0.0.1:5060 SIP/2.0\r\n" ++
        "Via: SIP/2.0/UDP 127.0.0.1:5060;branch=z9hG4bKackrtp\r\n" ++
        "From: <sip:alice@127.0.0.1:5060>;tag=aliceTag\r\n" ++
        "To: <sip:bob@127.0.0.1:5060>;tag=bobTag\r\n" ++
        "Call-ID: call-rtp\r\n" ++
        "CSeq: 1 ACK\r\n" ++
        "Content-Length: 0\r\n" ++
        "\r\n");
    try server.onAck(ack_req, test_alice_addr, &fwd_buf);

    const bye_req = try parseRequest("BYE sip:bob@127.0.0.1:5060 SIP/2.0\r\n" ++
        "Via: SIP/2.0/UDP 127.0.0.1:5060;branch=z9hG4bKbyertp\r\n" ++
        "From: <sip:alice@127.0.0.1:5060>;tag=aliceTag\r\n" ++
        "To: <sip:bob@127.0.0.1:5060>;tag=bobTag\r\n" ++
        "Call-ID: call-rtp\r\n" ++
        "CSeq: 2 BYE\r\n" ++
        "Content-Length: 0\r\n" ++
        "\r\n");
    try server.onBye(bye_req, test_alice_addr, &fwd_buf);
    try std.testing.expect(server.rtp_sessions.getSession(call_id) == null);
}

test "e2e duplicate REGISTER retransmission replays 200 OK" {
    var server = try testServer(std.testing.allocator);
    defer server.deinit();
    try server.auth.addUser("dup", "duppass");

    var resp_buf: [4096]u8 = undefined;
    try registerHandshake(&server, "dup", "duppass", test_alice_addr, &resp_buf, "dupreg@127.0.0.1", 5, 3600);
    try std.testing.expect(server.reg.lookup("sip:dup") != null);

    // A lower CSeq on the same Call-ID must not error.
    try registerHandshake(&server, "dup", "duppass", test_alice_addr, &resp_buf, "dupreg@127.0.0.1", 3, 3600);
    try std.testing.expect(server.reg.lookup("sip:dup") != null);
}

test "e2e REGISTER without credentials stores nothing" {
    var server = try testServer(std.testing.allocator);
    defer server.deinit();

    var resp_buf: [4096]u8 = undefined;
    const req = try parseRequest("REGISTER sip:alice@127.0.0.1:5060 SIP/2.0\r\n" ++
        "Via: SIP/2.0/UDP 127.0.0.1:5060;branch=z9hG4bKnoauth\r\n" ++
        "From: <sip:alice@127.0.0.1:5060>;tag=tagnoauth\r\n" ++
        "To: <sip:alice@127.0.0.1:5060>\r\n" ++
        "Call-ID: noauth@127.0.0.1\r\n" ++
        "CSeq: 1 REGISTER\r\n" ++
        "Contact: <sip:alice@127.0.0.1>\r\n" ++
        "Expires: 3600\r\n" ++
        "Content-Length: 0\r\n" ++
        "\r\n");
    try server.onRegister(req, test_alice_addr, &resp_buf);
    try std.testing.expect(server.reg.lookup("sip:alice@127.0.0.1:5060") == null);
}

test "e2e REGISTER with wrong password stores nothing" {
    var server = try testServer(std.testing.allocator);
    defer server.deinit();

    const nonce = try server.auth.issueNonce();
    const header = try auth.clientResponse(
        server.allocator,
        "alice",
        "wrongpass",
        nonce[0..],
        "REGISTER",
        "sip:alice@127.0.0.1:5060",
    );
    defer server.allocator.free(header);

    var raw_buf: [1024]u8 = undefined;
    const raw = std.fmt.bufPrint(&raw_buf, "REGISTER sip:alice@127.0.0.1:5060 SIP/2.0\r\n" ++
        "Via: SIP/2.0/UDP 127.0.0.1:5060;branch=z9hG4bKbadpass\r\n" ++
        "From: <sip:alice@127.0.0.1:5060>;tag=tagbadpass\r\n" ++
        "To: <sip:alice@127.0.0.1:5060>\r\n" ++
        "Call-ID: badpass@127.0.0.1\r\n" ++
        "CSeq: 1 REGISTER\r\n" ++
        "Contact: <sip:alice@127.0.0.1>\r\n" ++
        "Authorization: {s}\r\n" ++
        "Expires: 3600\r\n" ++
        "Content-Length: 0\r\n" ++
        "\r\n", .{header}) catch unreachable;

    var resp_buf: [4096]u8 = undefined;
    try server.onRegister(try parseRequest(raw), test_alice_addr, &resp_buf);
    try std.testing.expect(server.reg.lookup("sip:alice@127.0.0.1:5060") == null);
}

test "e2e REGISTER with stale nonce stores nothing" {
    var server = try testServer(std.testing.allocator);
    defer server.deinit();

    const nonce = try server.auth.issueNonce();
    const past = std.Io.Timestamp.now(std.testing.io, std.Io.Clock.real).toSeconds() - auth.nonce_ttl_secs - 1;
    const entry = server.auth.nonces.getPtr(nonce[0..]).?;
    entry.* = past;

    const header = try auth.clientResponse(
        server.allocator,
        "alice",
        "alicepass",
        nonce[0..],
        "REGISTER",
        "sip:alice@127.0.0.1:5060",
    );
    defer server.allocator.free(header);

    var raw_buf: [1024]u8 = undefined;
    const raw = std.fmt.bufPrint(&raw_buf, "REGISTER sip:alice@127.0.0.1:5060 SIP/2.0\r\n" ++
        "Via: SIP/2.0/UDP 127.0.0.1:5060;branch=z9hG4bKstale\r\n" ++
        "From: <sip:alice@127.0.0.1:5060>;tag=tagstale\r\n" ++
        "To: <sip:alice@127.0.0.1:5060>\r\n" ++
        "Call-ID: stale@127.0.0.1\r\n" ++
        "CSeq: 1 REGISTER\r\n" ++
        "Contact: <sip:alice@127.0.0.1>\r\n" ++
        "Authorization: {s}\r\n" ++
        "Expires: 3600\r\n" ++
        "Content-Length: 0\r\n" ++
        "\r\n", .{header}) catch unreachable;

    var resp_buf: [4096]u8 = undefined;
    try server.onRegister(try parseRequest(raw), test_alice_addr, &resp_buf);
    try std.testing.expect(server.reg.lookup("sip:alice@127.0.0.1:5060") == null);
}

test "e2e CANCEL with missing callee sends 481" {
    var server = try testServer(std.testing.allocator);
    defer server.deinit();

    var resp_buf: [4096]u8 = undefined;
    var fwd_buf: [4096]u8 = undefined;
    try registerUser(&server, "alice", test_alice_addr, &resp_buf);

    const call_id = "call-nocallee";
    _ = try call.ensureDialog(&server.calls, server.allocator, call_id, .{ .caller_addr = test_alice_addr });

    const cancel_req = try parseRequest("CANCEL sip:bob@127.0.0.1:5060 SIP/2.0\r\n" ++
        "Via: SIP/2.0/UDP 127.0.0.1:5060;branch=z9hG4bKcnocallee\r\n" ++
        "From: <sip:alice@127.0.0.1:5060>;tag=aliceTag\r\n" ++
        "To: <sip:bob@127.0.0.1:5060>\r\n" ++
        "Call-ID: call-nocallee\r\n" ++
        "CSeq: 1 CANCEL\r\n" ++
        "Content-Length: 0\r\n" ++
        "\r\n");
    try server.onCancel(cancel_req, test_alice_addr, &resp_buf, &fwd_buf);
}

test "e2e handleTimeout retransmits overdue INVITE transaction" {
    var server = try testServer(std.testing.allocator);
    defer server.deinit();

    var resp_buf: [4096]u8 = undefined;
    var fwd_buf: [4096]u8 = undefined;
    try registerUser(&server, "alice", test_alice_addr, &resp_buf);
    try registerUser(&server, "bob", test_bob_addr, &resp_buf);

    const call_id = "call-timer";
    try inviteHandshake(&server, call_id, "z9hG4bKtimer", test_alice_addr, false, &resp_buf, &fwd_buf);
    const dlg = server.calls.getPtr(call_id).?;
    try std.testing.expect(dlg.invite_txn != null);

    if (dlg.invite_txn) |*t| t.next_fire_at_ms = 0;

    server.handleTimeout();
    const fired_txn = server.calls.getPtr(call_id).?.invite_txn.?;
    try std.testing.expectEqual(@as(u8, 1), fired_txn.retransmit_count);
    try std.testing.expectEqual(@as(u32, 1000), fired_txn.t1_ms);
}

test "e2e Timer B expiry sends 408 and tears down the call" {
    var server = try testServer(std.testing.allocator);
    defer server.deinit();

    var resp_buf: [4096]u8 = undefined;
    var fwd_buf: [4096]u8 = undefined;
    try registerUser(&server, "alice", test_alice_addr, &resp_buf);
    try registerUser(&server, "bob", test_bob_addr, &resp_buf);

    const call_id = "call-timeout";
    try inviteHandshake(&server, call_id, "z9hG4bKtimeout", test_alice_addr, false, &resp_buf, &fwd_buf);
    try std.testing.expect(server.calls.get(call_id).?.call.state == .proceeding);

    const dlg = server.calls.getPtr(call_id).?;
    if (dlg.invite_txn) |*t| {
        const now_ms = std.Io.Timestamp.now(std.testing.io, std.Io.Clock.real).toMilliseconds();
        t.created_at_ms = now_ms - txn.timer_b_ms - 1;
        t.next_fire_at_ms = 0;
    }

    server.handleTimeout();

    try std.testing.expect(server.calls.get(call_id) == null);
}

test "e2e 2xx removes the INVITE client transaction" {
    var server = try testServer(std.testing.allocator);
    defer server.deinit();

    var resp_buf: [4096]u8 = undefined;
    var fwd_buf: [4096]u8 = undefined;
    try registerUser(&server, "alice", test_alice_addr, &resp_buf);
    try registerUser(&server, "bob", test_bob_addr, &resp_buf);

    const call_id = "call-2xx";
    try inviteHandshake(&server, call_id, "z9hG4bK2xx", test_alice_addr, false, &resp_buf, &fwd_buf);
    const invite_branch = server.calls.get(call_id).?.call.invite_branch.?;

    var raw_buf: [1024]u8 = undefined;
    const raw = std.fmt.bufPrint(&raw_buf, "SIP/2.0 200 OK\r\n" ++
        "Via: SIP/2.0/UDP 127.0.0.1:5060;branch={s}\r\n" ++
        "From: <sip:alice@127.0.0.1:5060>;tag=aliceTag\r\n" ++
        "To: <sip:bob@127.0.0.1:5060>;tag=bobTag\r\n" ++
        "Call-ID: call-2xx\r\n" ++
        "CSeq: 1 INVITE\r\n" ++
        "Content-Length: 0\r\n" ++
        "\r\n", .{invite_branch}) catch unreachable;
    try deliverResponse(&server, raw, test_bob_addr, &fwd_buf);

    try std.testing.expect(server.calls.get(call_id).?.call.state == .answered);
    try std.testing.expect(server.calls.get(call_id).?.invite_txn == null);
    const answered = server.calls.get(call_id).?.call;
    try std.testing.expect(answered.caller_via == null);
    try std.testing.expect(answered.caller_from == null);
    try std.testing.expect(answered.caller_to == null);
    try std.testing.expect(answered.invite_branch != null);
}

test "e2e 486 completes the transaction and Timer D sweeps it" {
    var server = try testServer(std.testing.allocator);
    defer server.deinit();

    var resp_buf: [4096]u8 = undefined;
    var fwd_buf: [4096]u8 = undefined;
    try registerUser(&server, "alice", test_alice_addr, &resp_buf);
    try registerUser(&server, "bob", test_bob_addr, &resp_buf);

    const call_id = "call-busy";
    try inviteHandshake(&server, call_id, "z9hG4bKbusy", test_alice_addr, false, &resp_buf, &fwd_buf);
    // Duped: handleResponse frees the dialog that owns the branch.
    const invite_branch = try std.testing.allocator.dupe(u8, server.calls.get(call_id).?.call.invite_branch.?);
    defer std.testing.allocator.free(invite_branch);

    var raw_buf: [1024]u8 = undefined;
    const raw = std.fmt.bufPrint(&raw_buf, "SIP/2.0 486 Busy Here\r\n" ++
        "Via: SIP/2.0/UDP 127.0.0.1:5060;branch={s}\r\n" ++
        "From: <sip:alice@127.0.0.1:5060>;tag=aliceTag\r\n" ++
        "To: <sip:bob@127.0.0.1:5060>;tag=bobTag\r\n" ++
        "Call-ID: call-busy\r\n" ++
        "CSeq: 1 INVITE\r\n" ++
        "Content-Length: 0\r\n" ++
        "\r\n", .{invite_branch}) catch unreachable;
    try deliverResponse(&server, raw, test_bob_addr, &fwd_buf);

    try std.testing.expect(server.calls.get(call_id) == null);

    // Timer D expiry terminates the transaction but keeps the dialog.
    const dlg = try call.ensureDialog(&server.calls, server.allocator, "call-timerd", .{ .caller_addr = test_alice_addr });
    dlg.invite_txn = try txn.makeTransaction(dlg.arena.allocator(), 0, "z9hG4bKtimerd", .INVITE, .invite, "INVITE x\r\n\r\n", test_alice_addr);
    dlg.completeInviteTxn(0);
    if (dlg.invite_txn) |*t| t.next_fire_at_ms = 0;
    server.handleTimeout();
    const after = server.calls.get("call-timerd").?;
    try std.testing.expect(after.invite_txn.?.state == .terminated);
}

test "e2e BYE removes the INVITE client transaction" {
    var server = try testServer(std.testing.allocator);
    defer server.deinit();

    var resp_buf: [4096]u8 = undefined;
    var fwd_buf: [4096]u8 = undefined;
    try registerUser(&server, "alice", test_alice_addr, &resp_buf);
    try registerUser(&server, "bob", test_bob_addr, &resp_buf);

    const call_id = "call-byetxn";
    try inviteHandshake(&server, call_id, "z9hG4bKbyetxn", test_alice_addr, false, &resp_buf, &fwd_buf);
    try std.testing.expect(server.calls.get(call_id).?.invite_txn != null);

    const bye_req = try parseRequest("BYE sip:bob@127.0.0.1:5060 SIP/2.0\r\n" ++
        "Via: SIP/2.0/UDP 127.0.0.1:5060;branch=z9hG4bKbyetxn1\r\n" ++
        "From: <sip:alice@127.0.0.1:5060>;tag=aliceTag\r\n" ++
        "To: <sip:bob@127.0.0.1:5060>;tag=bobTag\r\n" ++
        "Call-ID: call-byetxn\r\n" ++
        "CSeq: 2 BYE\r\n" ++
        "Content-Length: 0\r\n" ++
        "\r\n");
    try server.onBye(bye_req, test_alice_addr, &fwd_buf);
    try std.testing.expect(server.calls.get(call_id).?.invite_txn == null);
    try std.testing.expect(server.calls.get(call_id).?.call.state == .terminated);

    try deliverResponse(&server, "SIP/2.0 200 OK\r\n" ++
        "Via: SIP/2.0/UDP 127.0.0.1:5060;branch=z9hG4bKbyetxnresp\r\n" ++
        "From: <sip:alice@127.0.0.1:5060>;tag=aliceTag\r\n" ++
        "To: <sip:bob@127.0.0.1:5060>;tag=bobTag\r\n" ++
        "Call-ID: call-byetxn\r\n" ++
        "CSeq: 2 BYE\r\n" ++
        "Content-Length: 0\r\n" ++
        "\r\n", test_bob_addr, &fwd_buf);
    try std.testing.expect(server.calls.get(call_id) == null);
}

test "e2e rejected callee-BYE routes to callee and removes dialog" {
    var server = try testServer(std.testing.allocator);
    defer server.deinit();

    var bob_sock = try transport.UdpSocket.init(std.testing.io, 0);
    defer bob_sock.deinit();
    const bob_addr = std.Io.net.IpAddress{ .ip4 = std.Io.net.Ip4Address.loopback(bob_sock.socket.address.ip4.port) };

    var resp_buf: [4096]u8 = undefined;
    var fwd_buf: [4096]u8 = undefined;
    try registerUser(&server, "alice", test_alice_addr, &resp_buf);
    try registerHandshake(&server, "bob", "bobpass", bob_addr, &resp_buf, "bobreg@127.0.0.1", 1, 3600);
    {
        var drain_buf: [1024]u8 = undefined;
        _ = try bob_sock.recvFromTimeout(&drain_buf, transport.timeoutMs(2000));
        _ = try bob_sock.recvFromTimeout(&drain_buf, transport.timeoutMs(2000));
    }

    const call_id = "call-byereject";
    try inviteHandshake(&server, call_id, "z9hG4bKbyereject", test_alice_addr, false, &resp_buf, &fwd_buf);
    {
        var drain_buf: [1024]u8 = undefined;
        _ = try bob_sock.recvFromTimeout(&drain_buf, transport.timeoutMs(2000));
    }

    const bye_req = try parseRequest("BYE sip:alice@127.0.0.1:5060 SIP/2.0\r\n" ++
        "Via: SIP/2.0/UDP 127.0.0.1:5060;branch=z9hG4bKbyereject1\r\n" ++
        "From: <sip:bob@127.0.0.1:5060>;tag=bobTag\r\n" ++
        "To: <sip:alice@127.0.0.1:5060>;tag=aliceTag\r\n" ++
        "Call-ID: call-byereject\r\n" ++
        "CSeq: 1 BYE\r\n" ++
        "Content-Length: 0\r\n" ++
        "\r\n");
    try server.onBye(bye_req, bob_addr, &fwd_buf);
    try std.testing.expect(server.calls.get(call_id).?.call.state == .terminated);

    try std.testing.expect(server.calls.get(call_id).?.invite_txn == null or
        server.calls.get(call_id).?.invite_txn.?.response_buf == null);
    const txns_before = server.txn_layer.map.count();

    // Alice's 403 must reach bob, remove the dialog and cache nothing.
    try deliverResponse(&server, "SIP/2.0 403 Forbidden\r\n" ++
        "Via: SIP/2.0/UDP 127.0.0.1:5060;branch=z9hG4bKbyerejectresp\r\n" ++
        "From: <sip:alice@127.0.0.1:5060>;tag=aliceTag\r\n" ++
        "To: <sip:bob@127.0.0.1:5060>;tag=bobTag\r\n" ++
        "Call-ID: call-byereject\r\n" ++
        "CSeq: 1 BYE\r\n" ++
        "Content-Length: 0\r\n" ++
        "\r\n", test_alice_addr, &fwd_buf);

    var recv_buf: [2048]u8 = undefined;
    const got = try bob_sock.recvFromTimeout(&recv_buf, transport.timeoutMs(2000));
    try std.testing.expect(std.mem.find(u8, got.data, "SIP/2.0 403") != null);
    try std.testing.expect(server.calls.get(call_id) == null);
    try std.testing.expectEqual(txns_before, server.txn_layer.map.count());
}

/// Registers both users and drives a call through 200 and ACK (CSeq 1),
/// with bob's contact at `bob_addr`.
fn establishDialog(server: *Pbx, call_id: []const u8, bob_addr: std.Io.net.IpAddress, with_sdp: bool, resp_buf: []u8, fwd_buf: []u8) !void {
    try registerUser(server, "alice", test_alice_addr, resp_buf);
    try registerHandshake(server, "bob", "bobpass", bob_addr, resp_buf, "bobreg@127.0.0.1", 1, 3600);
    try inviteHandshake(server, call_id, "z9hG4bKestab", test_alice_addr, with_sdp, resp_buf, fwd_buf);
    var raw_buf: [2048]u8 = undefined;
    const ok_raw = try std.fmt.bufPrint(&raw_buf, "SIP/2.0 200 OK\r\n" ++
        "Via: SIP/2.0/UDP 127.0.0.1:5060;branch=z9hG4bKestabresp\r\n" ++
        "From: <sip:alice@127.0.0.1:5060>;tag=aliceTag\r\n" ++
        "To: <sip:bob@127.0.0.1:5060>;tag=bobTag\r\n" ++
        "Call-ID: {s}\r\n" ++
        "CSeq: 1 INVITE\r\n" ++
        "Content-Length: 0\r\n" ++
        "\r\n", .{call_id});
    try deliverResponse(server, ok_raw, bob_addr, fwd_buf);
    const ack_raw = try std.fmt.bufPrint(&raw_buf, "ACK sip:bob@127.0.0.1:5060 SIP/2.0\r\n" ++
        "Via: SIP/2.0/UDP 127.0.0.1:5060;branch=z9hG4bKestaback\r\n" ++
        "From: <sip:alice@127.0.0.1:5060>;tag=aliceTag\r\n" ++
        "To: <sip:bob@127.0.0.1:5060>;tag=bobTag\r\n" ++
        "Call-ID: {s}\r\n" ++
        "CSeq: 1 ACK\r\n" ++
        "Content-Length: 0\r\n" ++
        "\r\n", .{call_id});
    const ack_req = try parseRequest(ack_raw);
    try server.onAck(ack_req, test_alice_addr, fwd_buf);
}

test "e2e re-INVITE established forwards and updates caller leg" {
    var server = try testServer(std.testing.allocator);
    defer server.deinit();

    var bob_sock = try transport.UdpSocket.init(std.testing.io, 0);
    defer bob_sock.deinit();
    const bob_addr = std.Io.net.IpAddress{ .ip4 = std.Io.net.Ip4Address.loopback(bob_sock.socket.address.ip4.port) };

    var resp_buf: [4096]u8 = undefined;
    var fwd_buf: [4096]u8 = undefined;
    const call_id = "call-reinvite";
    try establishDialog(&server, call_id, bob_addr, true, &resp_buf, &fwd_buf);
    {
        // 401 and 200 for bob's REGISTER, then the INVITE and ACK.
        var drain_buf: [2048]u8 = undefined;
        _ = try bob_sock.recvFromTimeout(&drain_buf, transport.timeoutMs(2000));
        _ = try bob_sock.recvFromTimeout(&drain_buf, transport.timeoutMs(2000));
        _ = try bob_sock.recvFromTimeout(&drain_buf, transport.timeoutMs(2000));
        _ = try bob_sock.recvFromTimeout(&drain_buf, transport.timeoutMs(2000));
    }
    const orig_branch = try std.testing.allocator.dupe(u8, server.calls.get(call_id).?.call.invite_branch.?);
    defer std.testing.allocator.free(orig_branch);

    // No Authorization: re-INVITEs are not challenged.
    const re_req = try parseRequest("INVITE sip:bob@127.0.0.1:5060 SIP/2.0\r\n" ++
        "Via: SIP/2.0/UDP 127.0.0.1:5060;branch=z9hG4bKreinv3\r\n" ++
        "From: <sip:alice@127.0.0.1:5060>;tag=aliceTag\r\n" ++
        "To: <sip:bob@127.0.0.1:5060>;tag=bobTag\r\n" ++
        "Call-ID: call-reinvite\r\n" ++
        "CSeq: 3 INVITE\r\n" ++
        "Contact: <sip:alice@127.0.0.1>\r\n" ++
        "Content-Type: application/sdp\r\n" ++
        "Content-Length: 95\r\n" ++
        "\r\n" ++
        "v=0\r\no=alice 12345 67890 IN IP4 127.0.0.1\r\ns=sipp\r\nc=IN IP4 127.0.0.1\r\nm=audio 20002 RTP/AVP 0\r\n");
    try server.onInvite(re_req, test_alice_addr, &resp_buf, &fwd_buf);

    var recv_buf: [2048]u8 = undefined;
    const got = try bob_sock.recvFromTimeout(&recv_buf, transport.timeoutMs(2000));
    try std.testing.expect(std.mem.find(u8, got.data, "CSeq: 3 INVITE") != null);
    try std.testing.expect(std.mem.find(u8, got.data, "m=audio 20002") == null);
    try std.testing.expect(std.mem.find(u8, got.data, "m=audio 10002") != null);
    const dlg = server.calls.getPtr(call_id).?;
    try std.testing.expect(dlg.call.state == .established);
    try std.testing.expectEqualStrings(orig_branch, dlg.call.invite_branch.?);
    try std.testing.expectEqual(@as(u32, 3), dlg.call.invite_cseq);
    try std.testing.expect(dlg.invite_txn != null);
    // The relay keeps the old endpoint until the offer is accepted.
    const session = server.rtp_sessions.getSession(call_id).?;
    try std.testing.expectEqual(@as(u16, 20000), session.caller_rtp_port);
}

test "e2e established same-branch duplicate absorbs" {
    var server = try testServer(std.testing.allocator);
    defer server.deinit();

    var resp_buf: [4096]u8 = undefined;
    var fwd_buf: [4096]u8 = undefined;
    const call_id = "call-redup";
    try establishDialog(&server, call_id, test_bob_addr, false, &resp_buf, &fwd_buf);
    const cseq_before = server.calls.get(call_id).?.call.invite_cseq;

    // Junk auth would draw a 401 if this were not absorbed.
    const dup = try parseRequest("INVITE sip:bob@127.0.0.1:5060 SIP/2.0\r\n" ++
        "Via: SIP/2.0/UDP 127.0.0.1:5060;branch=z9hG4bKestab\r\n" ++
        "From: <sip:alice@127.0.0.1:5060>;tag=aliceTag\r\n" ++
        "To: <sip:bob@127.0.0.1:5060>;tag=bobTag\r\n" ++
        "Call-ID: call-redup\r\n" ++
        "CSeq: 1 INVITE\r\n" ++
        "Contact: <sip:alice@127.0.0.1>\r\n" ++
        "Authorization: Digest username=\"alice\", response=\"junk\"\r\n" ++
        "Content-Length: 0\r\n" ++
        "\r\n");
    try server.onInvite(dup, test_alice_addr, &resp_buf, &fwd_buf);
    try std.testing.expect(server.calls.get(call_id).?.call.state == .established);
    try std.testing.expectEqual(cseq_before, server.calls.get(call_id).?.call.invite_cseq);
}

test "e2e established stale-CSeq new-branch absorbs" {
    var server = try testServer(std.testing.allocator);
    defer server.deinit();

    var resp_buf: [4096]u8 = undefined;
    var fwd_buf: [4096]u8 = undefined;
    const call_id = "call-restale";
    try establishDialog(&server, call_id, test_bob_addr, false, &resp_buf, &fwd_buf);

    // A new branch without a higher CSeq is not a new offer.
    const stale = try parseRequest("INVITE sip:bob@127.0.0.1:5060 SIP/2.0\r\n" ++
        "Via: SIP/2.0/UDP 127.0.0.1:5060;branch=z9hG4bKrestale\r\n" ++
        "From: <sip:alice@127.0.0.1:5060>;tag=aliceTag\r\n" ++
        "To: <sip:bob@127.0.0.1:5060>;tag=bobTag\r\n" ++
        "Call-ID: call-restale\r\n" ++
        "CSeq: 1 INVITE\r\n" ++
        "Contact: <sip:alice@127.0.0.1>\r\n" ++
        "Content-Length: 0\r\n" ++
        "\r\n");
    try server.onInvite(stale, test_alice_addr, &resp_buf, &fwd_buf);
    try std.testing.expect(server.calls.get(call_id).?.call.state == .established);
    try std.testing.expectEqual(@as(u32, 1), server.calls.get(call_id).?.call.invite_cseq);
}

test "e2e 200-to-reinvite keeps established, completes txn" {
    var server = try testServer(std.testing.allocator);
    defer server.deinit();

    var resp_buf: [4096]u8 = undefined;
    var fwd_buf: [4096]u8 = undefined;
    const call_id = "call-re200";
    try establishDialog(&server, call_id, test_bob_addr, false, &resp_buf, &fwd_buf);

    const re_req = try parseRequest("INVITE sip:bob@127.0.0.1:5060 SIP/2.0\r\n" ++
        "Via: SIP/2.0/UDP 127.0.0.1:5060;branch=z9hG4bKre200\r\n" ++
        "From: <sip:alice@127.0.0.1:5060>;tag=aliceTag\r\n" ++
        "To: <sip:bob@127.0.0.1:5060>;tag=bobTag\r\n" ++
        "Call-ID: call-re200\r\n" ++
        "CSeq: 3 INVITE\r\n" ++
        "Contact: <sip:alice@127.0.0.1>\r\n" ++
        "Content-Length: 0\r\n" ++
        "\r\n");
    try server.onInvite(re_req, test_alice_addr, &resp_buf, &fwd_buf);
    try std.testing.expect(server.calls.get(call_id).?.invite_txn != null);

    var raw: [512]u8 = undefined;
    try deliverResponse(&server, try std.fmt.bufPrint(&raw, "SIP/2.0 200 OK\r\n" ++
        "Via: SIP/2.0/UDP 127.0.0.1:5060;branch={s}\r\n" ++
        "From: <sip:alice@127.0.0.1:5060>;tag=aliceTag\r\n" ++
        "To: <sip:bob@127.0.0.1:5060>;tag=bobTag\r\n" ++
        "Call-ID: call-re200\r\n" ++
        "CSeq: 3 INVITE\r\n" ++
        "Content-Length: 0\r\n" ++
        "\r\n", .{server.calls.get(call_id).?.call.reinvite.?.branch}), test_bob_addr, &fwd_buf);
    const dlg = server.calls.getPtr(call_id).?;
    try std.testing.expect(dlg.call.state == .established);
    try std.testing.expect(dlg.invite_txn.?.state == .completed);
}

test "e2e re-leg Timer-B 408s without teardown" {
    var server = try testServer(std.testing.allocator);
    defer server.deinit();

    var resp_buf: [4096]u8 = undefined;
    var fwd_buf: [4096]u8 = undefined;
    const call_id = "call-retimeout";
    try establishDialog(&server, call_id, test_bob_addr, false, &resp_buf, &fwd_buf);

    const re_req = try parseRequest("INVITE sip:bob@127.0.0.1:5060 SIP/2.0\r\n" ++
        "Via: SIP/2.0/UDP 127.0.0.1:5060;branch=z9hG4bKretimeout\r\n" ++
        "From: <sip:alice@127.0.0.1:5060>;tag=aliceTag\r\n" ++
        "To: <sip:bob@127.0.0.1:5060>;tag=bobTag\r\n" ++
        "Call-ID: call-retimeout\r\n" ++
        "CSeq: 3 INVITE\r\n" ++
        "Contact: <sip:alice@127.0.0.1>\r\n" ++
        "Content-Length: 0\r\n" ++
        "\r\n");
    try server.onInvite(re_req, test_alice_addr, &resp_buf, &fwd_buf);

    const dlg = server.calls.getPtr(call_id).?;
    if (dlg.invite_txn) |*t| {
        const now_ms = std.Io.Timestamp.now(std.testing.io, std.Io.Clock.real).toMilliseconds();
        t.created_at_ms = now_ms - txn.timer_b_ms - 1;
        t.next_fire_at_ms = 0;
    }

    server.handleTimeout();

    try std.testing.expect(server.calls.get(call_id) != null);
    try std.testing.expect(server.calls.get(call_id).?.call.state == .established);
}

test "e2e re-INVITE without SDP forwards unchanged" {
    var server = try testServer(std.testing.allocator);
    defer server.deinit();

    var resp_buf: [4096]u8 = undefined;
    var fwd_buf: [4096]u8 = undefined;
    const call_id = "call-renosdp";
    try establishDialog(&server, call_id, test_bob_addr, false, &resp_buf, &fwd_buf);
    const session_before = server.rtp_sessions.getSession(call_id);
    try std.testing.expect(session_before == null);

    const re_req = try parseRequest("INVITE sip:bob@127.0.0.1:5060 SIP/2.0\r\n" ++
        "Via: SIP/2.0/UDP 127.0.0.1:5060;branch=z9hG4bKrenosdp\r\n" ++
        "From: <sip:alice@127.0.0.1:5060>;tag=aliceTag\r\n" ++
        "To: <sip:bob@127.0.0.1:5060>;tag=bobTag\r\n" ++
        "Call-ID: call-renosdp\r\n" ++
        "CSeq: 3 INVITE\r\n" ++
        "Contact: <sip:alice@127.0.0.1>\r\n" ++
        "Content-Length: 0\r\n" ++
        "\r\n");
    try server.onInvite(re_req, test_alice_addr, &resp_buf, &fwd_buf);
    try std.testing.expect(server.calls.get(call_id).?.call.state == .established);
    try std.testing.expectEqual(@as(u32, 3), server.calls.get(call_id).?.call.invite_cseq);
    try std.testing.expect(server.rtp_sessions.getSession(call_id) == null);
}

test "e2e forwarded INVITE carries PBX-rewritten SDP" {
    var server = try testServer(std.testing.allocator);
    defer server.deinit();

    var bob_sock = try transport.UdpSocket.init(std.testing.io, 0);
    defer bob_sock.deinit();
    const bob_addr = std.Io.net.IpAddress{ .ip4 = std.Io.net.Ip4Address.loopback(bob_sock.socket.address.ip4.port) };

    var resp_buf: [4096]u8 = undefined;
    var fwd_buf: [4096]u8 = undefined;
    try registerUser(&server, "alice", test_alice_addr, &resp_buf);
    try registerHandshake(&server, "bob", "bobpass", bob_addr, &resp_buf, "bobreg@127.0.0.1", 1, 3600);
    // Drain the REGISTER's 401 and 200.
    {
        var drain_buf: [1024]u8 = undefined;
        _ = try bob_sock.recvFromTimeout(&drain_buf, transport.timeoutMs(2000));
        _ = try bob_sock.recvFromTimeout(&drain_buf, transport.timeoutMs(2000));
    }

    const call_id = "call-sdpfwd";
    try inviteHandshake(&server, call_id, "z9hG4bKsdpfwd", test_alice_addr, true, &resp_buf, &fwd_buf);

    var recv_buf: [2048]u8 = undefined;
    const got = try bob_sock.recvFromTimeout(&recv_buf, transport.timeoutMs(2000));
    const fwd_req = (try parser.parse(got.data)).request;

    const session = server.rtp_sessions.getSession(call_id).?;
    var port_buf: [32]u8 = undefined;
    const port_line = std.fmt.bufPrint(&port_buf, "m=audio {d} RTP/AVP", .{session.relay_callee_port}) catch unreachable;
    try std.testing.expect(std.mem.find(u8, fwd_req.body, port_line) != null);
    try std.testing.expect(std.mem.find(u8, fwd_req.body, "c=IN IP4 127.0.0.1") != null);
    try std.testing.expect(std.mem.find(u8, fwd_req.body, "m=audio 20000") == null);
}

test "e2e 486 retransmit replays cached error instead of re-forwarding" {
    var server = try testServer(std.testing.allocator);
    defer server.deinit();

    var resp_buf: [4096]u8 = undefined;
    var fwd_buf: [4096]u8 = undefined;
    try registerUser(&server, "alice", test_alice_addr, &resp_buf);
    try registerUser(&server, "bob", test_bob_addr, &resp_buf);

    const call_id = "call-486re";
    try inviteHandshake(&server, call_id, "z9hG4bKre", test_alice_addr, false, &resp_buf, &fwd_buf);
    const invite_branch = server.calls.get(call_id).?.call.invite_branch.?;
    try std.testing.expect(server.calls.get(call_id).?.invite_txn != null);

    // PBX Via first, caller Via second.
    var raw_buf: [1024]u8 = undefined;
    const raw = std.fmt.bufPrint(&raw_buf, "SIP/2.0 486 Busy Here\r\n" ++
        "Via: SIP/2.0/UDP 127.0.0.1:5060;branch={s}\r\n" ++
        "Via: SIP/2.0/UDP 127.0.0.1:5060;branch=z9hG4bKre\r\n" ++
        "From: <sip:alice@127.0.0.1:5060>;tag=aliceTag\r\n" ++
        "To: <sip:bob@127.0.0.1:5060>;tag=bobTag\r\n" ++
        "Call-ID: call-486re\r\n" ++
        "CSeq: 1 INVITE\r\n" ++
        "Content-Length: 0\r\n" ++
        "\r\n", .{invite_branch}) catch unreachable;
    try deliverResponse(&server, raw, test_bob_addr, &fwd_buf);

    // Only the caller-branch error cache remains.
    try std.testing.expect(server.calls.get(call_id) == null);
    try std.testing.expectEqual(@as(usize, 1), server.txn_layer.map.count());
    try std.testing.expect(server.txn_layer.getTransaction("z9hG4bKre", .INVITE).?.response_buf != null);

    try inviteHandshake(&server, call_id, "z9hG4bKre", test_alice_addr, false, &resp_buf, &fwd_buf);
    try std.testing.expect(server.calls.get(call_id) == null);
    try std.testing.expectEqual(@as(usize, 1), server.txn_layer.map.count());
}

test "e2e INVITE with exhausted Max-Forwards gets no dialog" {
    var server = try testServer(std.testing.allocator);
    defer server.deinit();

    var resp_buf: [4096]u8 = undefined;
    var fwd_buf: [4096]u8 = undefined;
    try registerUser(&server, "alice", test_alice_addr, &resp_buf);
    try registerUser(&server, "bob", test_bob_addr, &resp_buf);

    var raw_buf: [1024]u8 = undefined;
    const raw = std.fmt.bufPrint(&raw_buf, "INVITE sip:bob@127.0.0.1:5060 SIP/2.0\r\n" ++
        "Via: SIP/2.0/UDP 127.0.0.1:5060;branch=z9hG4bKmf0\r\n" ++
        "Max-Forwards: 0\r\n" ++
        "From: <sip:alice@127.0.0.1:5060>;tag=aliceTag\r\n" ++
        "To: <sip:bob@127.0.0.1:5060>\r\n" ++
        "Call-ID: call-mf0@127.0.0.1\r\n" ++
        "CSeq: 1 INVITE\r\n" ++
        "Contact: <sip:alice@127.0.0.1>\r\n" ++
        "Content-Length: 0\r\n" ++
        "\r\n", .{}) catch unreachable;
    const req = try parseRequest(raw);
    try server.onInvite(req, test_alice_addr, &resp_buf, &fwd_buf);

    try std.testing.expect(server.calls.get("call-mf0@127.0.0.1") == null);
    try std.testing.expectEqual(@as(usize, 0), server.txn_layer.map.count());
}

test "e2e INVITE past the dialog cap gets 503" {
    var server = try testServer(std.testing.allocator);
    defer server.deinit();

    var caller_sock = try transport.UdpSocket.init(std.testing.io, 0);
    defer caller_sock.deinit();
    const caller_addr = std.Io.net.IpAddress{ .ip4 = std.Io.net.Ip4Address.loopback(caller_sock.socket.address.ip4.port) };

    var resp_buf: [4096]u8 = undefined;
    var fwd_buf: [4096]u8 = undefined;
    try registerUser(&server, "alice", test_alice_addr, &resp_buf);
    try registerUser(&server, "bob", test_bob_addr, &resp_buf);

    var i: usize = 0;
    while (i < call.max_dialogs) : (i += 1) {
        var id_buf: [32]u8 = undefined;
        const id = std.fmt.bufPrint(&id_buf, "fill-{d}", .{i}) catch unreachable;
        _ = try call.ensureDialog(&server.calls, server.allocator, id, .{ .caller_addr = test_alice_addr });
    }
    try std.testing.expectEqual(call.max_dialogs, server.calls.count());

    // Authenticated, because overload is checked after auth.
    const nonce = try server.auth.issueNonce();
    const header = try auth.clientResponse(server.allocator, "alice", "alicepass", nonce[0..], "INVITE", "sip:bob@127.0.0.1:5060");
    defer server.allocator.free(header);
    var auth_line_buf: [512]u8 = undefined;
    const auth_line = std.fmt.bufPrint(&auth_line_buf, "Authorization: {s}\r\n", .{header}) catch unreachable;
    var cap_buf: [2048]u8 = undefined;
    const req = try parseRequest(std.fmt.bufPrint(&cap_buf, "INVITE sip:bob@127.0.0.1:5060 SIP/2.0\r\n" ++
        "Via: SIP/2.0/UDP 127.0.0.1:5060;branch=z9hG4bKcap503\r\n" ++
        "From: <sip:alice@127.0.0.1:5060>;tag=aliceTag\r\n" ++
        "To: <sip:bob@127.0.0.1:5060>\r\n" ++
        "Call-ID: call-cap503\r\n" ++
        "CSeq: 1 INVITE\r\n" ++
        "Contact: <sip:alice@127.0.0.1>\r\n" ++
        "{s}" ++
        "Content-Length: 0\r\n" ++
        "\r\n", .{auth_line}) catch unreachable);
    try server.onInvite(req, caller_addr, &resp_buf, &fwd_buf);

    var recv_buf: [1024]u8 = undefined;
    const got = try caller_sock.recvFromTimeout(&recv_buf, transport.timeoutMs(2000));
    try std.testing.expect(std.mem.startsWith(u8, got.data, "SIP/2.0 503"));
    try std.testing.expect(server.calls.get("call-cap503") == null);
    try std.testing.expectEqual(call.max_dialogs, server.calls.count());
}

test "e2e MESSAGE forwards the request and absorbs the callee's response" {
    var server = try testServer(std.testing.allocator);
    defer server.deinit();

    var alice = try transport.UdpSocket.init(std.testing.io, 0);
    defer alice.deinit();
    var bob = try transport.UdpSocket.init(std.testing.io, 0);
    defer bob.deinit();
    const alice_addr = std.Io.net.IpAddress{ .ip4 = std.Io.net.Ip4Address.loopback(alice.socket.address.ip4.port) };
    const bob_addr = std.Io.net.IpAddress{ .ip4 = std.Io.net.Ip4Address.loopback(bob.socket.address.ip4.port) };

    var resp_buf: [4096]u8 = undefined;
    var fwd_buf: [4096]u8 = undefined;
    try server.reg.register("sip:bob@127.0.0.1:5060", bob_addr, 3600, "bobreg", 1);

    const nonce = try server.auth.issueNonce();
    const credentials = try auth.clientResponse(std.testing.allocator, "alice", "alicepass", nonce[0..], "MESSAGE", "sip:bob@127.0.0.1:5060");
    defer std.testing.allocator.free(credentials);
    var raw: [1024]u8 = undefined;
    const req = try parseRequest(try std.fmt.bufPrint(&raw, "MESSAGE sip:bob@127.0.0.1:5060 SIP/2.0\r\n" ++
        "Via: SIP/2.0/UDP 127.0.0.1:5060;branch=z9hG4bKim\r\n" ++
        "From: <sip:alice@127.0.0.1:5060>;tag=a\r\n" ++
        "To: <sip:bob@127.0.0.1:5060>\r\n" ++
        "Call-ID: im-1\r\n" ++
        "CSeq: 1 MESSAGE\r\n" ++
        "Content-Type: text/plain\r\n" ++
        "Authorization: {s}\r\n" ++
        "Content-Length: 5\r\n" ++
        "\r\n" ++
        "hello", .{credentials}));
    try server.onMessage(req, alice_addr, &resp_buf, &fwd_buf);

    var recv_buf: [4096]u8 = undefined;
    const ok = try alice.recvFromTimeout(&recv_buf, transport.timeoutMs(2000));
    try std.testing.expect(std.mem.startsWith(u8, ok.data, "SIP/2.0 200 "));

    const got = try bob.recvFromTimeout(&recv_buf, transport.timeoutMs(2000));
    try std.testing.expect(std.mem.startsWith(u8, got.data, "MESSAGE sip:bob@127.0.0.1:5060 SIP/2.0\r\n"));
    try std.testing.expect(std.mem.endsWith(u8, got.data, "Content-Length: 5\r\n\r\nhello"));

    try deliverResponse(&server, "SIP/2.0 200 OK\r\n" ++
        "Via: SIP/2.0/UDP 127.0.0.1:5060;branch=z9hG4bKim\r\n" ++
        "From: <sip:alice@127.0.0.1:5060>;tag=a\r\n" ++
        "To: <sip:bob@127.0.0.1:5060>;tag=b\r\n" ++
        "Call-ID: im-1\r\n" ++
        "CSeq: 1 MESSAGE\r\n" ++
        "Content-Length: 0\r\n" ++
        "\r\n", bob_addr, &fwd_buf);
    try std.testing.expectError(error.Timeout, bob.recvFromTimeout(&recv_buf, transport.timeoutMs(100)));
}

test "e2e unsupported method gets 501 and the INVITE carries Record-Route" {
    var server = try testServer(std.testing.allocator);
    defer server.deinit();

    var peer = try transport.UdpSocket.init(std.testing.io, 0);
    defer peer.deinit();
    const peer_addr = std.Io.net.IpAddress{ .ip4 = std.Io.net.Ip4Address.loopback(peer.socket.address.ip4.port) };

    var resp_buf: [4096]u8 = undefined;
    var fwd_buf: [4096]u8 = undefined;
    var recv_buf: [4096]u8 = undefined;

    const info = "INFO sip:bob@127.0.0.1 SIP/2.0\r\n" ++
        "Via: SIP/2.0/UDP 127.0.0.1:5060;branch=z9hG4bKupd\r\n" ++
        "From: <sip:alice@127.0.0.1>;tag=a\r\n" ++
        "To: <sip:bob@127.0.0.1>;tag=b\r\n" ++
        "Call-ID: upd-1\r\n" ++
        "CSeq: 3 INFO\r\n" ++
        "Content-Length: 0\r\n\r\n";
    try std.testing.expectError(error.UnknownMethod, parser.parse(info));
    server.onUnparsed(error.UnknownMethod, info, peer_addr, &resp_buf);
    const got = (try peer.recvFromTimeout(&recv_buf, transport.timeoutMs(2000))).data;
    try std.testing.expect(std.mem.startsWith(u8, got, "SIP/2.0 501 "));
    try std.testing.expect(std.mem.find(u8, got, "CSeq: 3 INFO\r\n") != null);
    try std.testing.expect(std.mem.find(u8, got, "branch=z9hG4bKupd\r\n") != null);

    try registerUser(&server, "bob", peer_addr, &resp_buf);
    for (0..2) |_| _ = try peer.recvFromTimeout(&recv_buf, transport.timeoutMs(2000));
    try inviteHandshake(&server, "rr-1", "z9hG4bKrr", test_alice_addr, true, &resp_buf, &fwd_buf);
    const invite = (try peer.recvFromTimeout(&recv_buf, transport.timeoutMs(2000))).data;
    try std.testing.expect(std.mem.find(u8, invite, "\r\nRecord-Route: <sip:127.0.0.1:0;lr>\r\n") != null);
}

test "e2e OPTIONS to a registered user is answered and not forwarded" {
    var server = try testServer(std.testing.allocator);
    defer server.deinit();

    var alice = try transport.UdpSocket.init(std.testing.io, 0);
    defer alice.deinit();
    var bob = try transport.UdpSocket.init(std.testing.io, 0);
    defer bob.deinit();
    const alice_addr = std.Io.net.IpAddress{ .ip4 = std.Io.net.Ip4Address.loopback(alice.socket.address.ip4.port) };
    const bob_addr = std.Io.net.IpAddress{ .ip4 = std.Io.net.Ip4Address.loopback(bob.socket.address.ip4.port) };

    var resp_buf: [4096]u8 = undefined;
    try server.reg.register("sip:bob@127.0.0.1:5060", bob_addr, 3600, "bobreg", 1);

    const req = try parseRequest("OPTIONS sip:bob@127.0.0.1:5060 SIP/2.0\r\n" ++
        "Via: SIP/2.0/UDP 127.0.0.1:5060;branch=z9hG4bKopt\r\n" ++
        "From: <sip:alice@127.0.0.1:5060>;tag=a\r\n" ++
        "To: <sip:bob@127.0.0.1:5060>\r\n" ++
        "Call-ID: opt-1\r\n" ++
        "CSeq: 1 OPTIONS\r\n" ++
        "Content-Length: 0\r\n" ++
        "\r\n");
    try server.onOptions(req, alice_addr, &resp_buf);

    var recv_buf: [1024]u8 = undefined;
    const ok = try alice.recvFromTimeout(&recv_buf, transport.timeoutMs(2000));
    try std.testing.expect(std.mem.startsWith(u8, ok.data, "SIP/2.0 200 "));
    try std.testing.expectError(error.Timeout, bob.recvFromTimeout(&recv_buf, transport.timeoutMs(100)));
}

/// Alice and bob backed by real sockets, so a test can read what the PBX sends.
const Peers = struct {
    server: Pbx,
    alice: transport.UdpSocket,
    bob: transport.UdpSocket,
    alice_addr: std.Io.net.IpAddress,
    bob_addr: std.Io.net.IpAddress,
    resp_buf: [4096]u8 = undefined,
    fwd_buf: [4096]u8 = undefined,
    /// Backs the slices returned by `atAlice` and `atBob`.
    recv_buf: [4096]u8 = undefined,

    /// Registers both users and forwards an INVITE with SDP for `call_id`,
    /// draining the resulting datagrams. Initializes in place.
    fn init(self: *Peers, call_id: []const u8) !void {
        self.server = try testServer(std.testing.allocator);
        errdefer self.server.deinit();
        self.alice = try transport.UdpSocket.init(std.testing.io, 0);
        errdefer self.alice.deinit();
        self.bob = try transport.UdpSocket.init(std.testing.io, 0);
        errdefer self.bob.deinit();
        self.alice_addr = .{ .ip4 = std.Io.net.Ip4Address.loopback(self.alice.socket.address.ip4.port) };
        self.bob_addr = .{ .ip4 = std.Io.net.Ip4Address.loopback(self.bob.socket.address.ip4.port) };

        try registerUser(&self.server, "alice", self.alice_addr, &self.resp_buf);
        try registerUser(&self.server, "bob", self.bob_addr, &self.resp_buf);
        for (0..2) |_| { // each REGISTER drew a 401 and a 200
            _ = try self.atAlice();
            _ = try self.atBob();
        }
        try inviteHandshake(&self.server, call_id, "z9hG4bKpeer", self.alice_addr, true, &self.resp_buf, &self.fwd_buf);
        _ = try self.atAlice(); // 100 Trying
        _ = try self.atBob(); // forwarded INVITE
    }

    /// Closes both sockets and the server.
    fn deinit(self: *Peers) void {
        self.bob.deinit();
        self.alice.deinit();
        self.server.deinit();
    }

    /// Returns alice's next datagram, valid until the next receive.
    fn atAlice(self: *Peers) ![]const u8 {
        return (try self.alice.recvFromTimeout(&self.recv_buf, transport.timeoutMs(2000))).data;
    }

    /// Returns bob's next datagram, valid until the next receive.
    fn atBob(self: *Peers) ![]const u8 {
        return (try self.bob.recvFromTimeout(&self.recv_buf, transport.timeoutMs(2000))).data;
    }

    /// Fails if `sock` receives anything within 100 ms.
    fn expectSilence(sock: *transport.UdpSocket) !void {
        var buf: [4096]u8 = undefined;
        try std.testing.expectError(error.Timeout, sock.recvFromTimeout(&buf, transport.timeoutMs(100)));
    }

    /// Delivers bob's INVITE response, carrying the PBX's Via for the call.
    fn reply(self: *Peers, status: []const u8, call_id: []const u8, cseq: u32, body: []const u8) !void {
        var buf: [1024]u8 = undefined;
        const dlg = self.server.calls.get(call_id).?;
        // The transaction is gone once a 2xx ends it.
        const branch = if (dlg.invite_txn) |t| t.id.branch else dlg.call.invite_branch.?;
        const raw = try std.fmt.bufPrint(&buf, "SIP/2.0 {s}\r\n" ++
            "Via: SIP/2.0/UDP 127.0.0.1:5060;branch={s}\r\n" ++
            "Via: SIP/2.0/UDP 127.0.0.1:5060;branch=z9hG4bKpeer\r\n" ++
            "Record-Route: <sip:keep.me;lr>\r\n" ++
            "From: <sip:alice@127.0.0.1:5060>;tag=aliceTag\r\n" ++
            "To: <sip:bob@127.0.0.1:5060>;tag=bobTag\r\n" ++
            "Call-ID: {s}\r\n" ++
            "CSeq: {d} INVITE\r\n" ++
            "Content-Type: application/sdp\r\n" ++
            "Content-Length: {d}\r\n" ++
            "\r\n" ++
            "{s}", .{ status, branch, call_id, cseq, body.len, body });
        try deliverResponse(&self.server, raw, self.bob_addr, &self.fwd_buf);
    }
};

/// Minimal SDP answer offering bob's audio on port 4000.
const test_answer_sdp = "v=0\r\nc=IN IP4 127.0.0.1\r\nm=audio 4000 RTP/AVP 0\r\n";

test "e2e answered SDP keeps the callee's headers and the caller's Via" {
    var p: Peers = undefined;
    try p.init("c-ok");
    defer p.deinit();

    // Twice: a retransmitted 200 before the ACK must be relayed again.
    for (0..2) |_| {
        try p.reply("200 OK", "c-ok", 1, test_answer_sdp);
        const got = try p.atAlice();
        try std.testing.expectEqual(@as(usize, 1), std.mem.count(u8, got, "Via: "));
        try std.testing.expect(std.mem.find(u8, got, "branch=z9hG4bKpeer\r\n") != null);
        try std.testing.expectEqual(@as(usize, 1), std.mem.count(u8, got, "tag=bobTag"));
        try std.testing.expect(std.mem.find(u8, got, "Record-Route: <sip:keep.me;lr>\r\n") != null);
        const body = got[std.mem.find(u8, got, "\r\n\r\n").? + 4 ..];
        try std.testing.expect(std.mem.find(u8, body, "m=audio 4000") == null);
        var len_buf: [32]u8 = undefined;
        const len_line = try std.fmt.bufPrint(&len_buf, "Content-Length: {d}\r\n", .{body.len});
        try std.testing.expect(std.mem.find(u8, got, len_line) != null);
    }
}

test "e2e ringing stops Timer B; the ring limit CANCELs and 408s" {
    var p: Peers = undefined;
    try p.init("c-ring");
    defer p.deinit();

    try p.reply("180 Ringing", "c-ring", 1, "");
    _ = try p.atAlice();

    const t = &p.server.calls.getPtr("c-ring").?.invite_txn.?;
    t.created_at_ms -= txn.timer_b_ms + 1;
    p.server.handleTimeout();
    try std.testing.expect(p.server.calls.contains("c-ring"));
    try Peers.expectSilence(&p.bob);

    p.server.calls.getPtr("c-ring").?.invite_txn.?.next_fire_at_ms = 0;
    p.server.handleTimeout();
    try std.testing.expect(std.mem.startsWith(u8, try p.atBob(), "CANCEL sip:bob@"));
    try std.testing.expect(std.mem.startsWith(u8, try p.atAlice(), "SIP/2.0 408 "));
    try std.testing.expect(!p.server.calls.contains("c-ring"));
    try std.testing.expect(p.server.rtp_sessions.getSession("c-ring") == null);
}

test "e2e rejected INVITE is ACKed, including retransmits, and frees media" {
    var p: Peers = undefined;
    try p.init("c-busy");
    defer p.deinit();

    var branch_buf: [32]u8 = undefined;
    const branch = try std.fmt.bufPrint(&branch_buf, "{s}", .{p.server.calls.get("c-busy").?.call.invite_branch.?});
    var raw_buf: [1024]u8 = undefined;
    const busy = try std.fmt.bufPrint(&raw_buf, "SIP/2.0 486 Busy Here\r\n" ++
        "Via: SIP/2.0/UDP 127.0.0.1:5060;branch={s}\r\n" ++
        "From: <sip:alice@127.0.0.1:5060>;tag=aliceTag\r\n" ++
        "To: <sip:bob@127.0.0.1:5060>;tag=bobTag\r\n" ++
        "Call-ID: c-busy\r\n" ++
        "CSeq: 1 INVITE\r\n" ++
        "Content-Length: 0\r\n\r\n", .{branch});

    for (0..2) |i| {
        try deliverResponse(&p.server, busy, p.bob_addr, &p.fwd_buf);
        const ack = try p.atBob();
        try std.testing.expect(std.mem.startsWith(u8, ack, "ACK sip:bob@127.0.0.1:5060 SIP/2.0\r\n"));
        try std.testing.expect(std.mem.find(u8, ack, branch) != null);
        if (i == 0) try std.testing.expect(std.mem.startsWith(u8, try p.atAlice(), "SIP/2.0 486 "));
    }
    try Peers.expectSilence(&p.alice);
    try std.testing.expect(!p.server.calls.contains("c-busy"));
    try std.testing.expect(p.server.rtp_sessions.getSession("c-busy") == null);
}

test "e2e rejected re-INVITE keeps the call and its media" {
    var p: Peers = undefined;
    try p.init("c-re");
    defer p.deinit();

    try p.reply("200 OK", "c-re", 1, test_answer_sdp);
    _ = try p.atAlice();
    const dlg = p.server.calls.getPtr("c-re").?;
    dlg.call.state = .established;

    const reinvite = try parseRequest("INVITE sip:bob@127.0.0.1:5060 SIP/2.0\r\n" ++
        "Via: SIP/2.0/UDP 127.0.0.1:5060;branch=z9hG4bKpeer2\r\n" ++
        "From: <sip:alice@127.0.0.1:5060>;tag=aliceTag\r\n" ++
        "To: <sip:bob@127.0.0.1:5060>;tag=bobTag\r\n" ++
        "Call-ID: c-re\r\n" ++
        "CSeq: 2 INVITE\r\n" ++
        "Content-Length: 0\r\n\r\n");
    try p.server.onInvite(reinvite, p.alice_addr, &p.resp_buf, &p.fwd_buf);
    _ = try p.atBob();

    try p.reply("488 Not Acceptable Here", "c-re", 2, "");
    try std.testing.expect(std.mem.startsWith(u8, try p.atBob(), "ACK "));
    try std.testing.expect(std.mem.startsWith(u8, try p.atAlice(), "SIP/2.0 488 "));
    try std.testing.expect(p.server.calls.get("c-re").?.call.state == .established);
    try std.testing.expect(p.server.rtp_sessions.getSession("c-re") != null);

    const ack = try parseRequest("ACK sip:bob@127.0.0.1:5060 SIP/2.0\r\n" ++
        "Via: SIP/2.0/UDP 127.0.0.1:5060;branch=z9hG4bKpeer2\r\n" ++
        "From: <sip:alice@127.0.0.1:5060>;tag=aliceTag\r\n" ++
        "To: <sip:bob@127.0.0.1:5060>;tag=bobTag\r\n" ++
        "Call-ID: c-re\r\n" ++
        "CSeq: 2 ACK\r\n" ++
        "Content-Length: 0\r\n\r\n");
    try p.server.onAck(ack, p.alice_addr, &p.fwd_buf);
    try Peers.expectSilence(&p.bob);
}

test "e2e callee re-INVITE goes to the caller, and its answer and ACK come back" {
    var p: Peers = undefined;
    try p.init("c-hold");
    defer p.deinit();

    try p.reply("200 OK", "c-hold", 1, test_answer_sdp);
    _ = try p.atAlice();
    p.server.calls.getPtr("c-hold").?.call.state = .established;

    const template = "{s} sip:alice@127.0.0.1:5060 SIP/2.0\r\n" ++
        "Via: SIP/2.0/UDP 127.0.0.1:5060;branch=z9hG4bKhold{d}\r\n" ++
        "From: <sip:bob@127.0.0.1:5060>;tag=bobTag\r\n" ++
        "To: <sip:alice@127.0.0.1:5060>;tag=aliceTag\r\n" ++
        "Call-ID: c-hold\r\n" ++
        "CSeq: {d} {s}\r\n" ++
        "Content-Type: application/sdp\r\n" ++
        "Content-Length: {d}\r\n\r\n{s}";
    const offer = "v=0\r\nc=IN IP4 127.0.0.1\r\nm=audio 4002 RTP/AVP 0\r\na=sendonly\r\n";
    var raw: [1024]u8 = undefined;
    var buf: [1024]u8 = undefined;

    // A rejected offer (CSeq 1), then an accepted one (CSeq 2).
    for ([_]u32{ 1, 2 }) |cseq| {
        const invite = try parseRequest(try std.fmt.bufPrint(&raw, template, .{ "INVITE", cseq, cseq, "INVITE", offer.len, offer }));
        try p.server.onInvite(invite, p.bob_addr, &p.resp_buf, &p.fwd_buf);
        const session = p.server.rtp_sessions.getSession("c-hold").?;
        var port_buf: [32]u8 = undefined;
        const to_alice = try std.fmt.bufPrint(&port_buf, "m=audio {d} ", .{session.relay_caller_port});
        try std.testing.expect(std.mem.find(u8, try p.atAlice(), to_alice) != null);

        const branch = p.server.calls.get("c-hold").?.call.reinvite.?.branch;
        const status = if (cseq == 1) "488 Not Acceptable Here" else "200 OK";
        const body = if (cseq == 1) "" else test_answer_sdp;
        try deliverResponse(&p.server, try std.fmt.bufPrint(&buf, "SIP/2.0 {s}\r\n" ++
            "Via: SIP/2.0/UDP 127.0.0.1:5060;branch={s}\r\n" ++
            "Via: SIP/2.0/UDP 127.0.0.1:5060;branch=z9hG4bKhold{d}\r\n" ++
            "From: <sip:bob@127.0.0.1:5060>;tag=bobTag\r\n" ++
            "To: <sip:alice@127.0.0.1:5060>;tag=aliceTag\r\n" ++
            "Call-ID: c-hold\r\n" ++
            "CSeq: {d} INVITE\r\n" ++
            "Content-Type: application/sdp\r\n" ++
            "Content-Length: {d}\r\n\r\n{s}", .{ status, branch, cseq, cseq, body.len, body }), p.alice_addr, &p.fwd_buf);
        if (cseq == 1) try std.testing.expect(std.mem.startsWith(u8, try p.atAlice(), "ACK "));
        try std.testing.expect(std.mem.startsWith(u8, try p.atBob(), if (cseq == 1) "SIP/2.0 488 " else "SIP/2.0 200 "));
        try std.testing.expectEqual(@as(u16, if (cseq == 1) 4000 else 4002), p.server.rtp_sessions.getSession("c-hold").?.callee_rtp_port);

        const ack = try parseRequest(try std.fmt.bufPrint(&raw, template, .{ "ACK", cseq, cseq, "ACK", 0, "" }));
        try p.server.onAck(ack, p.bob_addr, &p.fwd_buf);
        if (cseq == 1) {
            try Peers.expectSilence(&p.alice);
        } else {
            try std.testing.expect(std.mem.startsWith(u8, try p.atAlice(), "ACK "));
        }
    }
}

test "e2e callee re-INVITE timeout sends 408 to the callee" {
    var p: Peers = undefined;
    try p.init("c-hold408");
    defer p.deinit();

    try p.reply("200 OK", "c-hold408", 1, test_answer_sdp);
    _ = try p.atAlice();
    p.server.calls.getPtr("c-hold408").?.call.state = .established;

    const invite = try parseRequest("INVITE sip:alice@127.0.0.1:5060 SIP/2.0\r\n" ++
        "Via: SIP/2.0/UDP 127.0.0.1:5060;branch=z9hG4bKlate\r\n" ++
        "From: <sip:bob@127.0.0.1:5060>;tag=bobTag\r\n" ++
        "To: <sip:alice@127.0.0.1:5060>;tag=aliceTag\r\n" ++
        "Call-ID: c-hold408\r\n" ++
        "CSeq: 7 INVITE\r\n" ++
        "Content-Length: 0\r\n\r\n");
    try p.server.onInvite(invite, p.bob_addr, &p.resp_buf, &p.fwd_buf);
    _ = try p.atAlice();

    const t = &p.server.calls.getPtr("c-hold408").?.invite_txn.?;
    t.created_at_ms -= txn.timer_b_ms + 1;
    t.next_fire_at_ms = 0;
    p.server.handleTimeout();
    const got = try p.atBob();
    try std.testing.expect(std.mem.startsWith(u8, got, "SIP/2.0 408 "));
    try std.testing.expect(std.mem.find(u8, got, "CSeq: 7 INVITE\r\n") != null);
    try std.testing.expect(p.server.calls.get("c-hold408").?.call.reinvite.?.outcome == .failed);
}

test "e2e in-dialog requests from a stranger are ignored" {
    var p: Peers = undefined;
    try p.init("c-spoof");
    defer p.deinit();

    var mallory = try transport.UdpSocket.init(std.testing.io, 0);
    defer mallory.deinit();
    const from = std.Io.net.IpAddress{ .ip4 = std.Io.net.Ip4Address.loopback(mallory.socket.address.ip4.port) };

    const template = "{s} sip:bob@127.0.0.1:5060 SIP/2.0\r\n" ++
        "Via: SIP/2.0/UDP 127.0.0.1:5060;branch=z9hG4bKspoof{s}\r\n" ++
        "From: <sip:alice@127.0.0.1:5060>;tag=aliceTag\r\n" ++
        "To: <sip:bob@127.0.0.1:5060>;tag=bobTag\r\n" ++
        "Call-ID: c-spoof\r\n" ++
        "CSeq: 2 {s}\r\n" ++
        "Content-Length: 0\r\n\r\n";
    var raw: [512]u8 = undefined;
    var recv: [1024]u8 = undefined;

    const cancel = try parseRequest(try std.fmt.bufPrint(&raw, template, .{ "CANCEL", "c", "CANCEL" }));
    try p.server.onCancel(cancel, from, &p.resp_buf, &p.fwd_buf);
    try std.testing.expect(std.mem.startsWith(u8, (try mallory.recvFromTimeout(&recv, transport.timeoutMs(2000))).data, "SIP/2.0 481 "));
    try std.testing.expect(p.server.calls.get("c-spoof").?.call.state == .proceeding);

    const bye = try parseRequest(try std.fmt.bufPrint(&raw, template, .{ "BYE", "b", "BYE" }));
    try p.server.onBye(bye, from, &p.fwd_buf);
    try std.testing.expect(std.mem.startsWith(u8, (try mallory.recvFromTimeout(&recv, transport.timeoutMs(2000))).data, "SIP/2.0 481 "));
    try std.testing.expect(p.server.calls.get("c-spoof").?.call.state == .proceeding);
    try std.testing.expect(p.server.rtp_sessions.getSession("c-spoof") != null);
    try Peers.expectSilence(&p.bob);

    try p.reply("200 OK", "c-spoof", 1, test_answer_sdp);
    _ = try p.atAlice();

    const ack = try parseRequest(try std.fmt.bufPrint(&raw, template, .{ "ACK", "a", "ACK" }));
    try p.server.onAck(ack, from, &p.fwd_buf);
    try std.testing.expect(p.server.calls.get("c-spoof").?.call.state == .answered);
    try Peers.expectSilence(&p.bob);

    p.server.calls.getPtr("c-spoof").?.call.state = .established;
    const reinvite = try parseRequest(try std.fmt.bufPrint(&raw, template, .{ "INVITE", "i", "INVITE" }));
    try p.server.onInvite(reinvite, from, &p.resp_buf, &p.fwd_buf);
    try std.testing.expectEqual(@as(u32, 1), p.server.calls.get("c-spoof").?.call.invite_cseq);
    try Peers.expectSilence(&p.bob);
}

test "e2e REGISTER honours the Contact expires parameter and reports the grant" {
    var p: Peers = undefined;
    try p.init("c-exp");
    defer p.deinit();

    // The Contact parameter overrides the Expires header; 0 unregisters.
    for ([_]u32{ 120, 0 }, 1..) |expires, i| {
        const nonce = try p.server.auth.issueNonce();
        const value = try auth.clientResponse(std.testing.allocator, "bob", "bobpass", nonce[0..], "REGISTER", "sip:bob@127.0.0.1:5060");
        defer std.testing.allocator.free(value);
        var raw: [1024]u8 = undefined;
        const req = try parseRequest(try std.fmt.bufPrint(&raw, "REGISTER sip:bob@127.0.0.1:5060 SIP/2.0\r\n" ++
            "Via: SIP/2.0/UDP 127.0.0.1:5060;branch=z9hG4bKexp{d}\r\n" ++
            "From: <sip:bob@127.0.0.1:5060>;tag=e\r\n" ++
            "To: <sip:bob@127.0.0.1:5060>\r\n" ++
            "Call-ID: exp\r\n" ++
            "CSeq: {d} REGISTER\r\n" ++
            "Contact: <sip:bob@127.0.0.1;ob>;expires={d}\r\n" ++
            "Expires: 3600\r\n" ++
            "Authorization: {s}\r\n" ++
            "Content-Length: 0\r\n\r\n", .{ i, i, expires, value }));
        try p.server.onRegister(req, p.bob_addr, &p.resp_buf);

        var line_buf: [32]u8 = undefined;
        const granted = try std.fmt.bufPrint(&line_buf, "\r\nExpires: {d}\r\n", .{expires});
        try std.testing.expect(std.mem.find(u8, try p.atBob(), granted) != null);
        const found = p.server.reg.lookup("sip:bob");
        if (expires == 0) {
            try std.testing.expect(found == null);
        } else {
            const now = std.Io.Timestamp.now(std.testing.io, std.Io.Clock.real).toSeconds();
            try std.testing.expect(found.?.expires_at <= now + expires);
        }
    }
}

test "e2e REGISTER for another user's address gets 403" {
    var p: Peers = undefined;
    try p.init("c-hijack");
    defer p.deinit();

    // Both a rebind and an unregister of bob must be refused.
    for ([_]u32{ 3600, 0 }) |expires| {
        const fresh = try p.server.auth.issueNonce();
        const auth_value = try auth.clientResponse(std.testing.allocator, "alice", "alicepass", fresh[0..], "REGISTER", "sip:bob@127.0.0.1:5060");
        defer std.testing.allocator.free(auth_value);
        var raw: [1024]u8 = undefined;
        const req = try parseRequest(try std.fmt.bufPrint(&raw, "REGISTER sip:bob@127.0.0.1:5060 SIP/2.0\r\n" ++
            "Via: SIP/2.0/UDP 127.0.0.1:5060;branch=z9hG4bKhijack{d}\r\n" ++
            "From: <sip:bob@127.0.0.1:5060>;tag=h\r\n" ++
            "To: <sip:bob@127.0.0.1:5060>\r\n" ++
            "Call-ID: hijack\r\n" ++
            "CSeq: 1 REGISTER\r\n" ++
            "Authorization: {s}\r\n" ++
            "Expires: {d}\r\n" ++
            "Content-Length: 0\r\n\r\n", .{ expires, auth_value, expires }));
        try p.server.onRegister(req, p.alice_addr, &p.resp_buf);
        try std.testing.expect(std.mem.startsWith(u8, try p.atAlice(), "SIP/2.0 403 "));
        try std.testing.expect(call.addressEqual(p.server.reg.lookup("sip:bob").?.address, p.bob_addr));
    }
}

test "e2e unanswered BYE frees the dialog after Timer F" {
    var p: Peers = undefined;
    try p.init("c-gone");
    defer p.deinit();

    try p.reply("200 OK", "c-gone", 1, test_answer_sdp);
    _ = try p.atAlice();
    const bye = try parseRequest("BYE sip:bob@127.0.0.1:5060 SIP/2.0\r\n" ++
        "Via: SIP/2.0/UDP 127.0.0.1:5060;branch=z9hG4bKgone\r\n" ++
        "From: <sip:alice@127.0.0.1:5060>;tag=aliceTag\r\n" ++
        "To: <sip:bob@127.0.0.1:5060>;tag=bobTag\r\n" ++
        "Call-ID: c-gone\r\n" ++
        "CSeq: 2 BYE\r\n" ++
        "Content-Length: 0\r\n\r\n");
    try p.server.onBye(bye, p.alice_addr, &p.fwd_buf);
    p.server.handleTimeout();
    try std.testing.expect(p.server.calls.contains("c-gone"));

    p.server.calls.getPtr("c-gone").?.call.bye_deadline_ms = 0;
    p.server.handleTimeout();
    try std.testing.expect(!p.server.calls.contains("c-gone"));
}

test "e2e responses from strangers or without a dialog are not relayed" {
    var p: Peers = undefined;
    try p.init("c-stray");
    defer p.deinit();

    const template = "SIP/2.0 486 Busy Here\r\n" ++
        "Via: SIP/2.0/UDP 127.0.0.1:5060;branch={s}\r\n" ++
        "From: <sip:alice@127.0.0.1:5060>;tag=aliceTag\r\n" ++
        "To: <sip:bob@127.0.0.1:5060>;tag=bobTag\r\n" ++
        "Call-ID: {s}\r\n" ++
        "CSeq: 1 INVITE\r\n" ++
        "Content-Length: 0\r\n\r\n";
    var raw: [512]u8 = undefined;
    const branch = p.server.calls.get("c-stray").?.call.invite_branch.?;
    try deliverResponse(&p.server, try std.fmt.bufPrint(&raw, template, .{ branch, "c-stray" }), test_alice_addr, &p.fwd_buf);
    try std.testing.expect(p.server.calls.get("c-stray").?.call.state == .proceeding);
    try Peers.expectSilence(&p.alice);

    try deliverResponse(&p.server, "SIP/2.0 200 OK\r\n" ++
        "Via: SIP/2.0/UDP 127.0.0.1:5060;branch=z9hG4bKnone\r\n" ++
        "From: <sip:alice@127.0.0.1>;tag=a\r\n" ++
        "To: <sip:bob@127.0.0.1>;tag=b\r\n" ++
        "Call-ID: nobody\r\n" ++
        "CSeq: 1 BYE\r\n" ++
        "Content-Length: 0\r\n\r\n", p.bob_addr, &p.fwd_buf);
    try Peers.expectSilence(&p.bob);
}

/// An INVITE or MESSAGE from alice's account claiming to be `from_user`.
fn authedRequest(server: *Pbx, buf: []u8, method: []const u8, from_user: []const u8) !msg.Request {
    const nonce = try server.auth.issueNonce();
    const value = try auth.clientResponse(std.testing.allocator, "alice", "alicepass", nonce[0..], method, "sip:bob@127.0.0.1:5060");
    defer std.testing.allocator.free(value);
    return parseRequest(try std.fmt.bufPrint(buf, "{s} sip:bob@127.0.0.1:5060 SIP/2.0\r\n" ++
        "Via: SIP/2.0/UDP 127.0.0.1:5060;branch=z9hG4bK{s}{s}\r\n" ++
        "From: <sip:{s}@127.0.0.1:5060>;tag=a\r\n" ++
        "To: <sip:bob@127.0.0.1:5060>\r\n" ++
        "Call-ID: who-{s}\r\n" ++
        "CSeq: 1 {s}\r\n" ++
        "Authorization: {s}\r\n" ++
        "Content-Length: 0\r\n\r\n", .{ method, method, from_user, from_user, method, method, value }));
}

test "e2e From must name the authenticated user" {
    var p: Peers = undefined;
    try p.init("c-from");
    defer p.deinit();

    var raw: [1024]u8 = undefined;
    try p.server.onInvite(try authedRequest(&p.server, &raw, "INVITE", "bob"), p.alice_addr, &p.resp_buf, &p.fwd_buf);
    try std.testing.expect(std.mem.startsWith(u8, try p.atAlice(), "SIP/2.0 403 "));
    try p.server.onMessage(try authedRequest(&p.server, &raw, "MESSAGE", "bob"), p.alice_addr, &p.resp_buf, &p.fwd_buf);
    try std.testing.expect(std.mem.startsWith(u8, try p.atAlice(), "SIP/2.0 403 "));
    try Peers.expectSilence(&p.bob);
}

test "e2e MESSAGE retransmit replays the answer without redelivering" {
    var p: Peers = undefined;
    try p.init("c-again");
    defer p.deinit();

    var raw: [1024]u8 = undefined;
    const req = try authedRequest(&p.server, &raw, "MESSAGE", "alice");
    for (0..2) |_| {
        try p.server.onMessage(req, p.alice_addr, &p.resp_buf, &p.fwd_buf);
        try std.testing.expect(std.mem.startsWith(u8, try p.atAlice(), "SIP/2.0 200 "));
    }
    _ = try p.atBob();
    try Peers.expectSilence(&p.bob);
}

test "keep-alive datagrams are not answered" {
    var p: Peers = undefined;
    try p.init("c-ka");
    defer p.deinit();

    p.server.onUnparsed(error.MalformedStartLine, "\r\n", p.alice_addr, &p.resp_buf);
    try Peers.expectSilence(&p.alice);
}

test "e2e answered call without an ACK is dropped after 64*T1" {
    var p: Peers = undefined;
    try p.init("c-noack");
    defer p.deinit();

    try p.reply("200 OK", "c-noack", 1, test_answer_sdp);
    p.server.handleTimeout();
    try std.testing.expect(p.server.calls.contains("c-noack"));

    p.server.calls.getPtr("c-noack").?.call.last_activity_ms -= call.ack_timeout_ms;
    p.server.handleTimeout();
    try std.testing.expect(!p.server.calls.contains("c-noack"));
    try std.testing.expect(p.server.rtp_sessions.getSession("c-noack") == null);
}

test "e2e established call is dropped when idle, kept while audio arrives" {
    var p: Peers = undefined;
    try p.init("c-idle");
    defer p.deinit();

    try p.reply("200 OK", "c-idle", 1, test_answer_sdp);
    const dlg = p.server.calls.getPtr("c-idle").?;
    dlg.call.state = .established;

    // Long past the limit, but a packet arrived since the last pass.
    dlg.call.last_activity_ms -= call.idle_timeout_ms;
    p.server.rtp_sessions.getSession("c-idle").?.heard = true;
    p.server.handleTimeout();
    try std.testing.expect(p.server.calls.contains("c-idle"));

    p.server.calls.getPtr("c-idle").?.call.last_activity_ms -= call.idle_timeout_ms;
    p.server.handleTimeout();
    try std.testing.expect(!p.server.calls.contains("c-idle"));
    try std.testing.expect(p.server.rtp_sessions.getSession("c-idle") == null);
}

test "e2e session timer headers are forwarded, added and expire the call" {
    var p: Peers = undefined;
    try p.init("c-se-setup");
    defer p.deinit();

    const invite = try parseRequest("INVITE sip:bob SIP/2.0\r\n" ++
        "Via: SIP/2.0/UDP 127.0.0.1:5060;branch=z9hG4bKse\r\n" ++
        "From: <sip:alice@127.0.0.1>;tag=a\r\n" ++
        "To: <sip:bob@127.0.0.1>\r\n" ++
        "Call-ID: c-se\r\n" ++
        "CSeq: 1 INVITE\r\n" ++
        "k: 100rel, timer\r\n" ++
        "x: 3600;refresher=uac\r\n" ++
        "Min-SE: 120\r\n" ++
        "Content-Length: 0\r\n\r\n");
    const contact = p.server.reg.lookup("sip:bob").?;
    try p.server.forwardNewInvite(invite, p.alice_addr, contact, p.server.scratch.allocator(), &p.resp_buf, &p.fwd_buf);
    _ = try p.atAlice(); // 100
    const forwarded = try p.atBob();
    try std.testing.expect(std.mem.find(u8, forwarded, "\r\nSupported: timer\r\n") != null);
    try std.testing.expect(std.mem.find(u8, forwarded, "100rel") == null);
    try std.testing.expect(std.mem.find(u8, forwarded, "\r\nSession-Expires: 1800;refresher=uac\r\n") != null);
    try std.testing.expect(std.mem.find(u8, forwarded, "\r\nMin-SE: 120\r\n") != null);

    // The callee ignores timers, so the PBX asks the caller to refresh.
    for (0..2) |_| {
        try p.reply("200 OK", "c-se", 1, test_answer_sdp);
        const ok = try p.atAlice();
        try std.testing.expect(std.mem.find(u8, ok, "\r\nSession-Expires: 1800;refresher=uac\r\nRequire: timer\r\n") != null);
    }

    const dlg = p.server.calls.getPtr("c-se").?;
    dlg.call.state = .established;
    dlg.call.session_deadline_ms = 0;
    p.server.handleTimeout();
    try std.testing.expect(!p.server.calls.contains("c-se"));
}

test "e2e UPDATE is forwarded between the parties and refreshes the session" {
    var p: Peers = undefined;
    try p.init("c-upd");
    defer p.deinit();

    try p.reply("200 OK", "c-upd", 1, test_answer_sdp);
    _ = try p.atAlice();
    const dlg = p.server.calls.getPtr("c-upd").?;
    // Neither side asked to refresh.
    try std.testing.expect(dlg.call.session_deadline_ms == null);

    const update = try parseRequest("UPDATE sip:bob@127.0.0.1:5060 SIP/2.0\r\n" ++
        "Via: SIP/2.0/UDP 127.0.0.1:5060;branch=z9hG4bKpeer2\r\n" ++
        "From: <sip:alice@127.0.0.1:5060>;tag=aliceTag\r\n" ++
        "To: <sip:bob@127.0.0.1:5060>;tag=bobTag\r\n" ++
        "Call-ID: c-upd\r\n" ++
        "CSeq: 2 UPDATE\r\n" ++
        "Supported: timer\r\n" ++
        "Session-Expires: 90\r\n" ++
        "Content-Length: 0\r\n\r\n");
    try p.server.onUpdate(update, p.alice_addr, &p.resp_buf, &p.fwd_buf);
    try std.testing.expect(std.mem.startsWith(u8, try p.atAlice(), "SIP/2.0 491 "));

    dlg.call.state = .established;
    dlg.call.invite_cseq = 1;
    var stranger = try transport.UdpSocket.init(std.testing.io, 0);
    defer stranger.deinit();
    const stranger_addr = std.Io.net.IpAddress{ .ip4 = std.Io.net.Ip4Address.loopback(stranger.socket.address.ip4.port) };
    try p.server.onUpdate(update, stranger_addr, &p.resp_buf, &p.fwd_buf);
    var stranger_buf: [512]u8 = undefined;
    const refused = (try stranger.recvFromTimeout(&stranger_buf, transport.timeoutMs(2000))).data;
    try std.testing.expect(std.mem.startsWith(u8, refused, "SIP/2.0 481 "));
    try Peers.expectSilence(&p.bob);

    try p.server.onUpdate(update, p.alice_addr, &p.resp_buf, &p.fwd_buf);
    const forwarded = try p.atBob();
    try std.testing.expect(std.mem.startsWith(u8, forwarded, "UPDATE "));
    try std.testing.expect(std.mem.find(u8, forwarded, "\r\nSession-Expires: 90\r\n") != null);

    var raw_buf: [1024]u8 = undefined;
    const ok = try std.fmt.bufPrint(&raw_buf, "SIP/2.0 200 OK\r\n" ++
        "Via: SIP/2.0/UDP 127.0.0.1:5060;branch={s}\r\n" ++
        "Via: SIP/2.0/UDP 127.0.0.1:5060;branch=z9hG4bKpeer2\r\n" ++
        "From: <sip:alice@127.0.0.1:5060>;tag=aliceTag\r\n" ++
        "To: <sip:bob@127.0.0.1:5060>;tag=bobTag\r\n" ++
        "Call-ID: c-upd\r\n" ++
        "CSeq: 2 UPDATE\r\n" ++
        "Content-Length: 0\r\n\r\n", .{dlg.call.reinvite.?.branch});
    try deliverResponse(&p.server, ok, p.bob_addr, &p.fwd_buf);
    const relayed = try p.atAlice();
    try std.testing.expect(std.mem.find(u8, relayed, "\r\nSession-Expires: 90;refresher=uac\r\n") != null);
    try std.testing.expect(dlg.call.session_deadline_ms != null);
    try std.testing.expect(p.server.calls.contains("c-upd"));

    // A retransmission reaches the callee again, which replays its answer.
    try p.server.onUpdate(update, p.alice_addr, &p.resp_buf, &p.fwd_buf);
    try std.testing.expect(std.mem.startsWith(u8, try p.atBob(), "UPDATE "));
}

test "e2e forwarded CANCEL is resent until the callee answers it" {
    var p: Peers = undefined;
    try p.init("c-can");
    defer p.deinit();

    try p.reply("180 Ringing", "c-can", 1, "");
    _ = try p.atAlice();
    const cancel = try parseRequest("CANCEL sip:bob@127.0.0.1:5060 SIP/2.0\r\n" ++
        "Via: SIP/2.0/UDP 127.0.0.1:5060;branch=z9hG4bKpeer\r\n" ++
        "From: <sip:alice@127.0.0.1:5060>;tag=aliceTag\r\n" ++
        "To: <sip:bob@127.0.0.1:5060>\r\n" ++
        "Call-ID: c-can\r\n" ++
        "CSeq: 1 CANCEL\r\n" ++
        "Content-Length: 0\r\n\r\n");
    for (0..2) |_| {
        try p.server.onCancel(cancel, p.alice_addr, &p.resp_buf, &p.fwd_buf);
        try std.testing.expect(std.mem.startsWith(u8, try p.atAlice(), "SIP/2.0 200 "));
    }
    try std.testing.expect(std.mem.startsWith(u8, try p.atBob(), "CANCEL "));
    try Peers.expectSilence(&p.bob);

    p.server.calls.getPtr("c-can").?.cancel_txn.?.next_fire_at_ms = 0;
    p.server.handleTimeout();
    try std.testing.expect(std.mem.startsWith(u8, try p.atBob(), "CANCEL "));

    try deliverResponse(&p.server, "SIP/2.0 200 OK\r\n" ++
        "Via: SIP/2.0/UDP 127.0.0.1:5060;branch=z9hG4bKx\r\n" ++
        "From: <sip:alice@127.0.0.1:5060>;tag=aliceTag\r\n" ++
        "To: <sip:bob@127.0.0.1:5060>;tag=bobTag\r\n" ++
        "Call-ID: c-can\r\n" ++
        "CSeq: 1 CANCEL\r\n" ++
        "Content-Length: 0\r\n\r\n", p.bob_addr, &p.fwd_buf);
    try std.testing.expect(p.server.calls.get("c-can").?.cancel_txn == null);
}

test "e2e copies of one BYE are forwarded with one branch" {
    var p: Peers = undefined;
    try p.init("c-byes");
    defer p.deinit();

    try p.reply("200 OK", "c-byes", 1, test_answer_sdp);
    _ = try p.atAlice();
    const bye = try parseRequest("BYE sip:bob@127.0.0.1:5060 SIP/2.0\r\n" ++
        "Via: SIP/2.0/UDP 127.0.0.1:5060;branch=z9hG4bKbyes\r\n" ++
        "From: <sip:alice@127.0.0.1:5060>;tag=aliceTag\r\n" ++
        "To: <sip:bob@127.0.0.1:5060>;tag=bobTag\r\n" ++
        "Call-ID: c-byes\r\n" ++
        "CSeq: 2 BYE\r\n" ++
        "Content-Length: 0\r\n\r\n");
    var first: [1024]u8 = undefined;
    try p.server.onBye(bye, p.alice_addr, &p.fwd_buf);
    const one = try p.atBob();
    @memcpy(first[0..one.len], one);
    try p.server.onBye(bye, p.alice_addr, &p.fwd_buf);
    try std.testing.expectEqualStrings(first[0..one.len], try p.atBob());
}

// Allocation baselines print per-op heap traffic. They count over
// page_allocator because SafeAllocator never reuses memory.
test "alloc baseline REGISTER handshake" {
    const test_alloc = @import("test_alloc.zig");
    var counting = test_alloc.Counting{ .parent = std.heap.page_allocator };
    var server = try testServer(counting.allocator());
    defer server.deinit();

    var resp_buf: [4096]u8 = undefined;
    try registerUser(&server, "alice", test_alice_addr, &resp_buf);
    std.debug.print("BASELINE register: allocs={d} frees={d} bytes={d} outstanding={d}\n", .{ counting.allocs, counting.frees, counting.bytes_allocated, counting.outstanding() });
}

test "alloc baseline INVITE forward" {
    const test_alloc = @import("test_alloc.zig");
    var counting = test_alloc.Counting{ .parent = std.heap.page_allocator };
    var server = try testServer(counting.allocator());
    defer server.deinit();

    var resp_buf: [4096]u8 = undefined;
    var fwd_buf: [4096]u8 = undefined;
    try registerUser(&server, "alice", test_alice_addr, &resp_buf);
    try registerUser(&server, "bob", test_bob_addr, &resp_buf);
    const before = counting.allocs;
    const bytes_before = counting.bytes_allocated;
    try inviteHandshake(&server, "call-base", "z9hG4bKbase", test_alice_addr, false, &resp_buf, &fwd_buf);
    std.debug.print("BASELINE invite-forward: op-allocs={d} op-bytes={d}\n", .{ counting.allocs - before, counting.bytes_allocated - bytes_before });
    try std.testing.expect(server.calls.get("call-base") != null);
}

test "alloc baseline BYE teardown" {
    const test_alloc = @import("test_alloc.zig");
    var counting = test_alloc.Counting{ .parent = std.heap.page_allocator };
    var server = try testServer(counting.allocator());
    defer server.deinit();

    var resp_buf: [4096]u8 = undefined;
    var fwd_buf: [4096]u8 = undefined;
    try registerUser(&server, "alice", test_alice_addr, &resp_buf);
    try registerUser(&server, "bob", test_bob_addr, &resp_buf);
    try inviteHandshake(&server, "call-basebye", "z9hG4bKbasebye", test_alice_addr, false, &resp_buf, &fwd_buf);
    const before = counting.allocs;
    const bye_req = try parseRequest("BYE sip:bob@127.0.0.1:5060 SIP/2.0\r\n" ++
        "Via: SIP/2.0/UDP 127.0.0.1:5060;branch=z9hG4bKbasebye1\r\n" ++
        "From: <sip:alice@127.0.0.1:5060>;tag=aliceTag\r\n" ++
        "To: <sip:bob@127.0.0.1:5060>;tag=bobTag\r\n" ++
        "Call-ID: call-basebye\r\n" ++
        "CSeq: 2 BYE\r\n" ++
        "Content-Length: 0\r\n" ++
        "\r\n");
    try server.onBye(bye_req, test_alice_addr, &fwd_buf);
    try deliverResponse(&server, "SIP/2.0 200 OK\r\n" ++
        "Via: SIP/2.0/UDP 127.0.0.1:5060;branch=z9hG4bKbasebyeresp\r\n" ++
        "From: <sip:alice@127.0.0.1:5060>;tag=aliceTag\r\n" ++
        "To: <sip:bob@127.0.0.1:5060>;tag=bobTag\r\n" ++
        "Call-ID: call-basebye\r\n" ++
        "CSeq: 2 BYE\r\n" ++
        "Content-Length: 0\r\n" ++
        "\r\n", test_bob_addr, &fwd_buf);
    std.debug.print("BASELINE bye-teardown: op-allocs={d}\n", .{counting.allocs - before});
    try std.testing.expect(server.calls.get("call-basebye") == null);
}

test "alloc baseline bare INVITE 401" {
    const test_alloc = @import("test_alloc.zig");
    var counting = test_alloc.Counting{ .parent = std.heap.page_allocator };
    var server = try testServer(counting.allocator());
    defer server.deinit();

    var resp_buf: [4096]u8 = undefined;
    var fwd_buf: [4096]u8 = undefined;
    try registerUser(&server, "alice", test_alice_addr, &resp_buf);
    const before = counting.allocs;
    const req = try parseRequest("INVITE sip:nobody@127.0.0.1:5060 SIP/2.0\r\n" ++
        "Via: SIP/2.0/UDP 127.0.0.1:5060;branch=z9hG4bKbase404\r\n" ++
        "From: <sip:alice@127.0.0.1:5060>;tag=aliceTag\r\n" ++
        "To: <sip:nobody@127.0.0.1:5060>\r\n" ++
        "Call-ID: call-base404\r\n" ++
        "CSeq: 1 INVITE\r\n" ++
        "Contact: <sip:alice@127.0.0.1>\r\n" ++
        "Content-Length: 0\r\n" ++
        "\r\n");
    try server.onInvite(req, test_alice_addr, &resp_buf, &fwd_buf);
    std.debug.print("BASELINE bare-invite-401: op-allocs={d}\n", .{counting.allocs - before});
}

test "alloc baseline 404 miss avoids lookup alloc" {
    const test_alloc = @import("test_alloc.zig");
    var counting = test_alloc.Counting{ .parent = std.heap.page_allocator };
    var server = try testServer(counting.allocator());
    defer server.deinit();

    var resp_buf: [4096]u8 = undefined;
    var fwd_buf: [4096]u8 = undefined;
    try registerUser(&server, "alice", test_alice_addr, &resp_buf);

    // An unregistered AOR also tries the username key, which must not allocate.
    const nonce = try server.auth.issueNonce();
    const header = try auth.clientResponse(server.allocator, "alice", "alicepass", nonce[0..], "INVITE", "sip:nobody@127.0.0.1:5060");
    defer server.allocator.free(header);
    var auth_line_buf: [512]u8 = undefined;
    const auth_line = std.fmt.bufPrint(&auth_line_buf, "Authorization: {s}\r\n", .{header}) catch unreachable;
    var raw_buf: [2048]u8 = undefined;
    const raw = std.fmt.bufPrint(&raw_buf, "INVITE sip:nobody@127.0.0.1:5060 SIP/2.0\r\n" ++
        "Via: SIP/2.0/UDP 127.0.0.1:5060;branch=z9hG4bKbasemiss\r\n" ++
        "From: <sip:alice@127.0.0.1:5060>;tag=aliceTag\r\n" ++
        "To: <sip:nobody@127.0.0.1:5060>\r\n" ++
        "Call-ID: call-basemiss\r\n" ++
        "CSeq: 1 INVITE\r\n" ++
        "Contact: <sip:alice@127.0.0.1>\r\n" ++
        "{s}" ++
        "Content-Length: 0\r\n" ++
        "\r\n", .{auth_line}) catch unreachable;
    // Warm up map growth on another branch (the same one would replay from
    // cache). Nonces are single-use, so each leg needs its own.
    var warm_buf: [2048]u8 = undefined;
    var warm_auth_buf: [512]u8 = undefined;
    const warm_nonce = try server.auth.issueNonce();
    const warm_header = try auth.clientResponse(server.allocator, "alice", "alicepass", warm_nonce[0..], "INVITE", "sip:nobody@127.0.0.1:5060");
    defer server.allocator.free(warm_header);
    const warm_auth = try std.fmt.bufPrint(&warm_auth_buf, "Authorization: {s}\r\n", .{warm_header});
    const warm_raw = try std.fmt.bufPrint(&warm_buf, "INVITE sip:nobody@127.0.0.1:5060 SIP/2.0\r\n" ++
        "Via: SIP/2.0/UDP 127.0.0.1:5060;branch=z9hG4bKbasemiss0\r\n" ++
        "From: <sip:alice@127.0.0.1:5060>;tag=aliceTag\r\n" ++
        "To: <sip:nobody@127.0.0.1:5060>\r\n" ++
        "Call-ID: call-basemiss0\r\n" ++
        "CSeq: 1 INVITE\r\n" ++
        "Contact: <sip:alice@127.0.0.1>\r\n" ++
        "{s}" ++
        "Content-Length: 0\r\n" ++
        "\r\n", .{warm_auth});
    try server.onInvite(try parseRequest(warm_raw), test_alice_addr, &resp_buf, &fwd_buf);
    const before = counting.allocs;
    try server.onInvite(try parseRequest(raw), test_alice_addr, &resp_buf, &fwd_buf);
    const op_allocs = counting.allocs - before;
    std.debug.print("BASELINE 404-miss: op-allocs={d}\n", .{op_allocs});
    const cached = server.txn_layer.getTransaction("z9hG4bKbasemiss", .INVITE);
    try std.testing.expect(cached != null and cached.?.response_buf != null);
    // Only retained cache state may allocate.
    try std.testing.expectEqual(@as(usize, 3), op_allocs);
    try std.testing.expectEqual(@as(usize, 3), op_allocs);
    try std.testing.expect(server.calls.get("call-basemiss") == null);
}
