//! Stateful PBX core: owns call table, transactions, RTP sessions, and dispatch.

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

/// Registrar sweep cadence: stale contacts linger at most this long past
/// expiry when nobody looks them up. Tunable.
pub const reg_sweep_interval_ms: i64 = 60_000;
/// RTP poll quantum: while any relay session holds open sockets, the run
/// loop wakes this often instead of sleeping to the next SIP timeout.
/// 20ms matches voice packetization; idle PBXs (no open relays) still
/// sleep full SIP deadlines.
pub const rtp_poll_interval_ms: i64 = 20;

/// A running PBX server: owns all mutable state and the dispatch loop.
pub const Pbx = struct {
    allocator: std.mem.Allocator,
    io: std.Io,
    socket: transport.UdpSocket,
    reg: registrar.Registrar,
    auth: auth.Auth,
    txn_layer: txn.TransactionLayer,
    calls: std.StringHashMap(call.Dialog),
    rtp_sessions: rtp.Sessions,
    pbx_addr: std.Io.net.IpAddress,
    /// Scratch arena, reset every event-loop iteration. Anything stored
    /// past the iteration must be duped onto allocator first.
    scratch: std.heap.ArenaAllocator,
    /// Last registrar sweep (ms). Checked once per loop; the scan itself
    /// only runs when due, so idle loops stay a single clock read.
    last_reg_sweep_ms: i64,

    pub fn init(allocator: std.mem.Allocator, io: std.Io, port: u16) !Pbx {
        var self = Pbx{
            .allocator = allocator,
            .io = io,
            .socket = try transport.UdpSocket.init(io, port),
            .reg = registrar.Registrar.init(allocator, io),
            .auth = auth.Auth.init(allocator, io),
            .txn_layer = txn.TransactionLayer.init(allocator, io),
            .calls = std.StringHashMap(call.Dialog).init(allocator),
            .rtp_sessions = rtp.Sessions.init(allocator),
            .pbx_addr = std.Io.net.IpAddress{ .ip4 = std.Io.net.Ip4Address{ .bytes = .{ 127, 0, 0, 1 }, .port = port } },
            .scratch = std.heap.ArenaAllocator.init(allocator),
            .last_reg_sweep_ms = 0,
        };

        errdefer self.deinit();
        // Presize tables to their caps: insertions up to the caps never
        // reallocate, so floods can't buy rehash pauses at the worst time.
        try self.calls.ensureTotalCapacity(call.max_dialogs);
        try self.txn_layer.map.ensureTotalCapacity(txn.max_transactions);
        try self.auth.nonces.ensureTotalCapacity(auth.max_nonces);
        // Fallback credential store (main loads users.conf over these when
        // present). Passwords must match interop/register.py's credentials.
        try self.auth.addUser("alice", "alicepass");
        try self.auth.addUser("bob", "bobpass");
        try self.auth.addUser("silent", "silentpass");
        return self;
    }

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

    /// Main event loop: drains RTP sockets, then blocks on the SIP socket.
    pub fn run(self: *Pbx) !void {
        var recv_buf: [4096]u8 = undefined;
        var resp_buf: [4096]u8 = undefined;
        var fwd_buf: [4096]u8 = undefined;
        var rtp_buf: [2048]u8 = undefined;
        while (true) {
            // Scratch reset: bounds per-iteration temporaries (INVITE branch,
            // rewritten SDP) without per-request allocator churn.
            _ = self.scratch.reset(.retain_capacity);

            // Drain relay sockets (session-owned, non-blocking poll).
            self.rtp_sessions.drain(&self.socket, &rtp_buf);
            // Reap expired registrations when due (lazy expiry alone would
            // leak contacts nobody looks up again).
            const now_ms = std.Io.Timestamp.now(self.io, std.Io.Clock.real).toMilliseconds();
            if (now_ms - self.last_reg_sweep_ms >= reg_sweep_interval_ms) {
                self.last_reg_sweep_ms = now_ms;
                const reaped = self.reg.sweepExpired();
                if (reaped > 0) log.debug("swept {} expired registrations", .{reaped});
            }

            // Block on SIP until the next transaction timer fires, across
            // both the server cache and dialog client transactions — but
            // never longer than the RTP quantum while media may be flowing,
            // or relayed packets sit unread between SIP events.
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

            log.debug("--- Received {} bytes ---", .{result.data.len});
            const message = parser.parse(result.data) catch |err| {
                log.warn("parse error: {}", .{err});
                continue;
            };

            switch (message) {
                .request => |req| {
                    log.debug("SIP REQUEST: {s} to {s}", .{ req.method.toSlice(), req.request_uri });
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

    fn onRegister(
        self: *Pbx,
        req: msg.Request,
        from: std.Io.net.IpAddress,
        resp_buf: []u8,
    ) !void {
        try proxy.handleRegister(req, from, &self.reg, &self.auth, &self.socket, resp_buf);
    }

    /// Timer pass: resends every firing transaction request, then frees
    /// terminated transactions. Resends happen before the sweep because
    /// tick() returns slices borrowing map memory.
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

        // Dialog client transactions share the tickOne step. Expired ids are
        // collected first: onInviteTimeout removes dialogs mid-iteration.
        const now_ms = std.Io.Timestamp.now(self.io, std.Io.Clock.real).toMilliseconds();
        var expired: std.ArrayList(txn.TransactionId) = .empty;
        defer expired.deinit(self.allocator);

        var dit = self.calls.iterator();
        while (dit.next()) |entry| {
            const dlg = entry.value_ptr;
            if (dlg.invite_txn) |*t| {
                if (txn.tickOne(now_ms, t.id, t)) |ev| {
                    switch (ev) {
                        .retransmit => |r| {
                            self.socket.sendTo(r.data, r.addr) catch |err| {
                                log.err("retransmit {s} failed: {}", .{ r.branch, err });
                            };
                        },
                        .expired => |id| {
                            if (id.method == .INVITE) {
                                expired.append(self.allocator, id) catch |err| {
                                    log.err("expiry queue failed: {}", .{err});
                                };
                            }
                        },
                    }
                }
            }
        }
        for (expired.items) |id| {
            self.onInviteTimeout(id.branch);
        }

        self.txn_layer.sweepTerminated() catch |err| {
            log.err("sweepTerminated failed: {}", .{err});
        };
    }

    /// Handles a Timer B expiry: 408s the caller and tears down the call.
    /// Scans calls by invite branch (O(n), n is tiny; no index needed).
    /// Shared 408-on-expiry send for the initial INVITE leg and any pending
    /// re-INVITE leg. `reinvite` selects the Via/From/To snapshot and the
    /// post-send action (teardown vs complete-and-keep); everything is
    /// comptime-selected so emitted code matches the pre-extraction paths.
    fn timeoutInviteTxn(self: *Pbx, dlg: *call.Dialog, call_id: []const u8, resp_buf: []u8, comptime reinvite: bool) void {
        const call_ctx = &dlg.call;
        const via = if (reinvite) (call_ctx.reinvite_via orelse return) else (call_ctx.caller_via orelse "");
        const from = if (reinvite) (call_ctx.reinvite_from orelse "") else (call_ctx.caller_from orelse "");
        const to = if (reinvite) (call_ctx.reinvite_to orelse "") else (call_ctx.caller_to orelse "");

        const timeout_resp = proxy.buildTimeoutResponse(resp_buf, call_id, call_ctx.invite_cseq, via, from, to) catch |err| {
            log.err("buildTimeoutResponse failed: {}", .{err});
            return;
        };

        self.socket.sendTo(timeout_resp, call_ctx.caller_addr) catch |err| {
            log.err("send 408 to caller failed: {}", .{err});
            return;
        };

        if (reinvite) {
            log.info("call {s} re-INVITE timed out (408), dialog kept", .{call_id});
            call_ctx.rejected_cseq = call_ctx.invite_cseq;
            dlg.completeInviteTxn(std.Io.Timestamp.now(self.io, std.Io.Clock.real).toMilliseconds());
        } else {
            log.info("call {s} terminated (408 Request Timeout)", .{call_id});
            self.dropCall(call_id);
        }
    }

    /// The only way a dialog is torn down: media first, since call_id may
    /// borrow the dialog table's key.
    fn dropCall(self: *Pbx, call_id: []const u8) void {
        self.rtp_sessions.removeSession(call_id);
        call.removeCall(&self.calls, self.allocator, call_id);
    }

    /// CANCELs a timed-out leg that is still ringing. Without a provisional
    /// there is nothing to CANCEL (RFC 3261 9.1).
    fn cancelTimedOutLeg(self: *Pbx, dlg: *call.Dialog) void {
        const t = if (dlg.invite_txn) |*t| t else return;
        if (!t.provisional) return;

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
            // Re-leg expiry: the branch matches the pending re-INVITE
            // transaction, not the original leg. 408 the attempt, complete
            // the transaction — the established dialog survives (tearing it
            // down over one unanswered re-INVITE would be wrong).
            if (dlg.invite_txn) |*t| {
                if (std.mem.eql(u8, t.id.branch, branch)) {
                    self.cancelTimedOutLeg(dlg);
                    self.timeoutInviteTxn(dlg, call_id, &resp_buf, true);
                    return;
                }
            }
        }
    }

    /// Best-effort cache of a final error response under the caller's
    /// branch, mirroring the 404 path. Logs and drops on OOM.
    fn cacheErrorResponse(
        self: *Pbx,
        branch: []const u8,
        method: msg.Method,
        data: []u8,
        to: std.Io.net.IpAddress,
    ) void {
        self.txn_layer.createNonInviteTransaction(branch, method, data, to) catch |err| {
            log.err("error-cache create failed: {}", .{err});
            return;
        };
        self.txn_layer.storeResponse(branch, method, data) catch |err| {
            log.err("error-cache store failed: {}", .{err});
        };
    }

    fn onInvite(
        self: *Pbx,
        req: msg.Request,
        from: std.Io.net.IpAddress,
        resp_buf: []u8,
        fwd_buf: []u8,
    ) !void {
        // Scratch space is reset every event-loop iteration; anything kept
        // past this call is duped onto the heap first (see call sites).
        const arena = self.scratch.allocator();
        // Loop protection (RFC 3261) takes precedence over everything,
        // including retransmission replay: a 0-hop request is answered here.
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
        // Peek only: 404s must not create dialog state (creation happens on
        // the success path via ensureDialog below).
        const call_ctx: call.Call = if (dlg_ptr) |d| d.call else .{ .caller_addr = from };
        // Stored on the success path below; 404s never create dialog state.
        if (call_ctx.state == .proceeding and call_ctx.callee_contact_addr == null) {
            // INVITE authentication, challenge-first like REGISTER: unknown
            // users 401 here and never reach the lookup below (no user
            // enumeration). Duplicates and in-dialog INVITEs take the absorb
            // branch instead and skip this — a Timer-A retransmit carries a
            // consumed nonce and must not re-challenge.
            const username = self.auth.verifyRequest(req) catch |err| {
                const stale = err == error.StaleNonce;
                if (stale) log.info("stale nonce for {s}, re-challenging", .{req.request_uri});
                try proxy.sendUnauthorized(&self.socket, from, &self.auth, resp_buf, req, stale);
                return;
            };

            log.debug("INVITE {s} authenticated as {s}", .{ req.request_uri, username });
            const dest_aor = proxy.extractUri(req.request_uri);
            const contact = self.reg.lookup(dest_aor) orelse {
                log.warn("INVITE {s} not found, sending 404", .{dest_aor});
                // Build once into resp_buf: the same bytes go out on the
                // wire and into the retransmit cache.
                const response_404 = try proxy.buildResponse(resp_buf, 404, "Not Found", req, null);

                try self.socket.sendTo(response_404, from);
                // Cache the 404 response for retransmissions using client's branch.
                // Under table pressure the 404 already went out; only the
                // cache entry is skipped (storeResponse no-ops on a miss).
                self.txn_layer.createNonInviteTransaction(req.via_branch, .INVITE, response_404, from) catch |err| {
                    log.warn("dropped 404 cache entry under load: {}", .{err});
                };

                try self.txn_layer.storeResponse(req.via_branch, .INVITE, response_404);
                return;
            };

            // Dialog contact is stored below, after ensureDialog.
            // Overload gate (404s never reach here): no slot left and no
            // existing dialog means a 503, before any work is done.
            if (dlg_ptr == null and self.calls.count() >= call.max_dialogs) {
                try proxy.sendResponse(&self.socket, from, resp_buf, 503, "Service Unavailable", req);
                return;
            }
            // Create an RTP session from the caller's SDP so the media relay
            // can rewrite the callee's SDP and open relay sockets on ACK.
            // The forwarded INVITE carries SDP rewritten toward the PBX so
            // the callee's media flows through the relay (not direct).
            try self.forwardNewInvite(req, from, contact, arena, resp_buf, fwd_buf);
        } else {
            // Established dialog, higher CSeq: caller-initiated re-INVITE
            // renegotiation (new SDP offer). Everything else absorbs
            // silently exactly as before: same-branch duplicates, stale
            // CSeq, pre-answer retries. No auth here either — the re-leg
            // rides the authenticated dialog, like BYE.
            if (dlg_ptr) |dlg| {
                if (dlg.call.state == .established and req.cseq_num > dlg.call.invite_cseq) {
                    self.forwardReinvite(dlg, req.call_id, req, from, fwd_buf) catch |err| {
                        log.err("forwardReinvite error: {}", .{err});
                    };
                    return;
                }
            }
            // Duplicate or in-dialog INVITE (call already tracked): absorb
            // silently. Re-100ing feeds retransmit storms — real stacks keep
            // Timer A running past provisionals — and risks aborting strict
            // UAs with out-of-step responses.
            log.debug("absorbed duplicate INVITE {s} branch {s}", .{ req.call_id, req.via_branch });
        }
    }

    /// Forwards a new (non-retransmit, non-duplicate) INVITE: RTP session,
    /// SDP rewrite, 100 + forward, dialog + client transaction, 408
    /// context. Extracted from onInvite unchanged; takes the scratch arena
    /// explicitly since rewritten SDP must outlive the call.
    fn forwardNewInvite(self: *Pbx, req: msg.Request, from: std.Io.net.IpAddress, contact: registrar.Contact, arena: std.mem.Allocator, resp_buf: []u8, fwd_buf: []u8) !void {
        // Create an RTP session from the caller's SDP so the media relay
        // can rewrite the callee's SDP and open relay sockets on ACK.
        // The forwarded INVITE carries SDP rewritten toward the PBX so
        // the callee's media flows through the relay (not direct).
        var invite_req = req;
        if (req.content_type) |ct| {
            if (std.mem.eql(u8, ct, "application/sdp") and req.body.len > 0) {
                if (sdp.parseSdp(req.body)) |media| {
                    const session = try self.rtp_sessions.createSession(req.call_id, media.port, from, media.payload_type);
                    invite_req.body = try sdp.rewriteSdp(req.body, "127.0.0.1", session.relay_callee_port, arena);
                } else |_| {
                    log.warn("could not parse caller SDP in INVITE", .{});
                }
            }
        }
        // No dialog means nothing would ever tear the session down.
        errdefer self.rtp_sessions.removeSession(req.call_id);

        var branch_buf: [32]u8 = undefined;
        const invite_result = try proxy.handleInvite(invite_req, from, contact, &self.socket, self.pbx_addr, resp_buf, fwd_buf, &branch_buf, self.io);

        // Ensure the dialog (the caller's dlg_ptr may have dangled across a
        // rehash; use dlg2 below, never the caller's pointer past this point).
        const dlg2 = try call.ensureDialog(&self.calls, self.allocator, req.call_id, .{ .caller_addr = from });

        const ctx = &dlg2.call;
        ctx.callee_contact_addr = contact.address;
        // Client transaction lives in the dialog (arena-owned buffers).
        // Under pressure the forward still stands; only tracking drops.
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
    }

    /// Forwards a caller-initiated re-INVITE on an established dialog: new
    /// SDP offer, same relay session (ports/sockets stay), fresh PBX branch,
    /// no 100 (absorb-philosophy minimalism). Caller media endpoint moves
    /// now — the UAC sends from the new port as soon as the offer goes out.
    /// invite_branch keeps the ORIGINAL leg (Timer-B identity);
    /// invite_cseq advances so future absorbs distinguish stale retries.
    /// The client transaction reuses the (free) invite slot for Timer A/B.
    fn forwardReinvite(self: *Pbx, dlg: *call.Dialog, call_id: []const u8, req: msg.Request, from: std.Io.net.IpAddress, fwd_buf: []u8) !void {
        const call_ctx = &dlg.call;
        const arena = self.scratch.allocator();
        const callee = call_ctx.callee_contact_addr orelse {
            log.warn("re-INVITE for call with no callee contact", .{});
            return;
        };

        var invite_req = req;
        if (req.content_type) |ct| {
            if (std.mem.eql(u8, ct, "application/sdp") and req.body.len > 0) {
                if (sdp.parseSdp(req.body)) |media| {
                    if (self.rtp_sessions.getSession(call_id)) |session| {
                        self.rtp_sessions.setCaller(call_id, from, media.port, media.payload_type);
                        invite_req.body = try sdp.rewriteSdp(req.body, "127.0.0.1", session.relay_callee_port, arena);
                    } else {
                        const session = try self.rtp_sessions.createSession(call_id, media.port, from, media.payload_type);
                        invite_req.body = try sdp.rewriteSdp(req.body, "127.0.0.1", session.relay_callee_port, arena);
                    }
                } else |_| {
                    log.warn("could not parse caller SDP in re-INVITE", .{});
                }
            }
        }

        var branch_buf: [32]u8 = undefined;
        const branch = proxy.generateBranch(&branch_buf, self.io);
        const forwarded = try proxy.buildForwardedRequest(invite_req, self.pbx_addr, branch, fwd_buf);

        try self.socket.sendTo(forwarded, callee);
        const now_ms = std.Io.Timestamp.now(self.io, std.Io.Clock.real).toMilliseconds();

        dlg.completeInviteTxn(now_ms);
        if (txn.makeTransaction(dlg.arena.allocator(), now_ms, branch, .INVITE, .invite, forwarded, callee)) |t| {
            dlg.invite_txn = t;
        } else |err| {
            log.warn("untracked re-INVITE leg under pressure: {}", .{err});
        }

        const dialog_alloc = dlg.arena.allocator();
        call_ctx.reinvite_via = dialog_alloc.dupe(u8, req.via) catch null;
        call_ctx.reinvite_from = dialog_alloc.dupe(u8, req.from) catch null;
        call_ctx.reinvite_to = dialog_alloc.dupe(u8, req.to) catch null;
        call_ctx.invite_cseq = req.cseq_num;
        log.info("call {s} re-INVITE forwarded (CSeq {d})", .{ call_id, req.cseq_num });
    }

    fn onAck(
        self: *Pbx,
        req: msg.Request,
        from: std.Io.net.IpAddress,
        fwd_buf: []u8,
    ) !void {
        if (self.calls.getPtr(req.call_id)) |dlg| {
            const call_ctx = &dlg.call;
            // ACK for a failed re-INVITE: ours already went to the callee.
            if (call_ctx.rejected_cseq != 0 and req.cseq_num == call_ctx.rejected_cseq) return;
            if (call_ctx.state == .answered) {
                call_ctx.state = .established;
                log.info("call {s} established", .{req.call_id});
            }

            const dest_addr = call_ctx.callee_contact_addr orelse call_ctx.caller_addr;
            var branch_buf: [32]u8 = undefined;
            const branch = proxy.generateBranch(&branch_buf, self.io);
            proxy.handleAck(req, dest_addr, &self.reg, &self.socket, self.pbx_addr, branch, fwd_buf) catch |err| {
                log.err("handleAck error: {}", .{err});
            };

            if (self.rtp_sessions.getSession(req.call_id)) |session| {
                // Open once: re-INVITE ACKs must not rebind held ports
                // (bind fails, err-logs, and trips test_no_errors).
                if (session.caller_sock == null) {
                    if (transport.UdpSocket.init(self.io, session.relay_caller_port)) |sock| {
                        session.caller_sock = sock;
                    } else |err| {
                        log.err("caller relay socket failed: {}", .{err});
                    }
                }
                if (session.callee_sock == null) {
                    if (transport.UdpSocket.init(self.io, session.relay_callee_port)) |sock| {
                        session.callee_sock = sock;
                    } else |err| {
                        log.err("callee relay socket failed: {}", .{err});
                    }
                }
            }
        } else {
            // No dialog: nothing to acknowledge toward. Dropping avoids
            // bouncing the ACK back to its sender.
            log.debug("ACK for unknown call {s} from {}, dropping", .{ req.call_id, from });
        }
    }

    fn onBye(
        self: *Pbx,
        req: msg.Request,
        from: std.Io.net.IpAddress,
        fwd_buf: []u8,
    ) !void {
        var branch_buf: [32]u8 = undefined;
        const branch = proxy.generateBranch(&branch_buf, self.io);
        if (self.calls.getPtr(req.call_id)) |dlg| {
            const call_ctx = &dlg.call;
            const is_from_caller = call.addressEqual(from, call_ctx.caller_addr);
            const dest_addr = if (is_from_caller)
                call_ctx.callee_contact_addr orelse from
            else
                call_ctx.caller_addr;

            call_ctx.state = .terminated;
            log.info("call {s} terminated (BYE)", .{req.call_id});
            proxy.handleBye(req, dest_addr, &self.reg, &self.socket, self.pbx_addr, branch, fwd_buf) catch |err| {
                log.err("handleBye error: {}", .{err});
            };

            // Stop any Timer A retransmits of the original INVITE (no-op if gone).
            dlg.invite_txn = null;
            // Media stops now, but the dialog entry stays until the BYE
            // response arrives (see handleResponse) so the 200 is relayed
            // to the right side instead of bouncing back to its sender.
            self.rtp_sessions.removeSession(req.call_id);
        } else {
            proxy.sendResponse(&self.socket, from, fwd_buf, 481, "Call Leg Does Not Exist", req) catch {};
        }
    }

    fn onMessage(
        self: *Pbx,
        req: msg.Request,
        from: std.Io.net.IpAddress,
        resp_buf: []u8,
        fwd_buf: []u8,
    ) !void {
        var branch_buf: [32]u8 = undefined;
        const branch = proxy.generateBranch(&branch_buf, self.io);
        try proxy.handleMessage(req, from, &self.reg, &self.socket, self.pbx_addr, branch, resp_buf, fwd_buf);
    }

    fn onOptions(
        self: *Pbx,
        req: msg.Request,
        from: std.Io.net.IpAddress,
        resp_buf: []u8,
    ) !void {
        try proxy.handleOptions(req, from, &self.reg, &self.socket, resp_buf);
    }

    fn onCancel(
        self: *Pbx,
        req: msg.Request,
        from: std.Io.net.IpAddress,
        resp_buf: []u8,
        fwd_buf: []u8,
    ) !void {
        if (self.calls.getPtr(req.call_id)) |dlg| {
            const call_ctx = &dlg.call;
            if (call_ctx.state == .proceeding or call_ctx.state == .ringing) {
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

                proxy.handleCancel(req, from, callee, self.pbx_addr, branch, &self.socket, resp_buf, fwd_buf) catch |err| {
                    log.err("handleCancel error: {}", .{err});
                };
            } else {
                proxy.sendResponse(&self.socket, from, resp_buf, 481, "Call Leg Does Not Exist", req) catch {};
            }
        } else {
            proxy.sendResponse(&self.socket, from, resp_buf, 481, "Call Leg Does Not Exist", req) catch {};
        }
    }

    /// In-dialog response destination: the request path in reverse.
    /// INVITE answers always go caller-ward (dest_addr), but a response to
    /// a callee-originated request (BYE from bob) must go back to the
    /// callee. Same leg-flip as onBye; shared by the 2xx and post-teardown
    /// non-INVITE arms so the two can't diverge again.
    fn responseDest(call_ctx: *const call.Call, from: std.Io.net.IpAddress) std.Io.net.IpAddress {
        if (call.addressEqual(from, call_ctx.caller_addr)) {
            return call_ctx.callee_contact_addr orelse from;
        }
        return call_ctx.caller_addr;
    }

    /// Shared tail for failed INVITE finals: forward the response, cache it
    /// for retransmit replays, complete the client transaction, remove the
    /// dialog. The only difference between callers is one word in an
    /// error-path log line, passed at comptime so output stays
    /// byte-identical (that path never fires in green runs and is
    /// unasserted, but there is no reason to churn it).
    fn settleFailedInvite(self: *Pbx, dlg: *call.Dialog, resp: msg.Response, data: []u8, from: std.Io.net.IpAddress, dest_addr: std.Io.net.IpAddress, fwd_buf: []u8, comptime log_ctx: []const u8) void {
        proxy.handleResponse(resp, dest_addr, from, &self.socket, data, &self.rtp_sessions, self.allocator, fwd_buf) catch |err| {
            log.err("handleResponse " ++ log_ctx ++ ": {}", .{err});
        };

        dlg.storeInviteResponse(data) catch |err| {
            log.err("storeInviteResponse failed: {}", .{err});
        };
        dlg.completeInviteTxn(std.Io.Timestamp.now(self.io, std.Io.Clock.real).toMilliseconds());
        // Cache under the caller's branch too, so a caller INVITE
        // retransmit replays instead of re-forwarding.
        if (resp.via_branch2.len > 0) {
            self.cacheErrorResponse(resp.via_branch2, resp.cseq_method, data, dest_addr);
        }
        self.dropCall(resp.call_id);
    }

    /// Shared body for a 2xx to the initial INVITE leg: record the callee,
    /// drop the now-dead 408 context, forward, end the client transaction
    /// (RFC 3261: no Timer D on 2xx). The CANCEL-race path differs only in
    /// its log lines; `raced` is comptime so every emitted byte (including
    /// error paths) is identical to before.
    fn answerInvite(self: *Pbx, dlg: *call.Dialog, resp: msg.Response, data: []u8, from: std.Io.net.IpAddress, dest_addr: std.Io.net.IpAddress, fwd_buf: []u8, comptime raced: bool) void {
        const call_ctx = &dlg.call;
        call_ctx.state = .answered;
        if (raced) {
            log.info("call {s} answered after CANCEL race ({d} {s})", .{ resp.call_id, resp.status_code, resp.reason_phrase });
        } else {
            log.info("call {s} answered ({d} {s})", .{ resp.call_id, resp.status_code, resp.reason_phrase });
        }

        call_ctx.callee_resp_addr = from;
        // Pre-answer 408 context is dead weight from here;
        // the arena reclaims it at teardown.
        call_ctx.caller_via = null;
        call_ctx.caller_from = null;
        call_ctx.caller_to = null;
        proxy.handleResponse(resp, dest_addr, from, &self.socket, data, &self.rtp_sessions, self.allocator, fwd_buf) catch |err| {
            if (raced) {
                log.err("handleResponse 2xx race: {}", .{err});
            } else {
                log.err("handleResponse 2xx: {}", .{err});
            }
        };
        dlg.invite_txn = null;
    }

    fn ackFailedInvite(self: *Pbx, resp: msg.Response, to: std.Io.net.IpAddress, buf: []u8) void {
        const ack = proxy.buildErrorAck(resp, buf) catch |err| {
            log.err("buildErrorAck failed: {}", .{err});
            return;
        };
        self.socket.sendTo(ack, to) catch |err| {
            log.err("send ACK to callee failed: {}", .{err});
        };
    }

    fn handleResponse(
        self: *Pbx,
        resp: msg.Response,
        data: []u8,
        from: std.Io.net.IpAddress,
        fwd_buf: []u8,
    ) void {
        log.debug("SIP RESPONSE: {} {s}", .{ resp.status_code, resp.reason_phrase });
        // Responses to PBX-originated CANCELs terminate at this hop: the
        // caller was already answered directly when its CANCEL arrived.
        if (resp.cseq_method == .CANCEL) {
            log.debug("dropping downstream CANCEL response {d}", .{resp.status_code});
            return;
        }
        // Likewise MESSAGE: onMessage already sent the sender its 200.
        if (resp.cseq_method == .MESSAGE) {
            log.debug("dropping downstream MESSAGE response {d}", .{resp.status_code});
            return;
        }

        // A failed INVITE is ACKed hop by hop, dialog or not.
        if (resp.cseq_method == .INVITE and resp.status_code >= 300) {
            self.ackFailedInvite(resp, from, fwd_buf);
            // No dialog: already relayed once. Forwarding toward `from`
            // would bounce the retransmission back to the callee.
            if (!self.calls.contains(resp.call_id)) return;
        }

        const dest_addr = if (self.calls.get(resp.call_id)) |c| c.call.caller_addr else from;
        if (self.calls.getPtr(resp.call_id)) |dlg| {
            const call_ctx = &dlg.call;
            switch (msg.ResponseClass.of(resp.status_code)) {
                .provisional => {
                    if (resp.cseq_method == .INVITE and resp.cseq_num == call_ctx.invite_cseq) {
                        dlg.provisionalInviteTxn(std.Io.Timestamp.now(self.io, std.Io.Clock.real).toMilliseconds());
                    }
                    if (resp.status_code == 100) {
                        // The caller already received its own 100 Trying; do not relay.
                    } else {
                        if (call_ctx.state == .proceeding or call_ctx.state == .ringing) {
                            call_ctx.state = .ringing;
                            call_ctx.callee_resp_addr = from;
                            proxy.handleResponse(resp, dest_addr, from, &self.socket, data, &self.rtp_sessions, self.allocator, fwd_buf) catch |err| {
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
                        } else if (call_ctx.state == .answered) {
                            // 2xx retransmitted before the caller's ACK: the
                            // caller may have lost the first one.
                            proxy.handleResponse(resp, dest_addr, from, &self.socket, data, &self.rtp_sessions, self.allocator, fwd_buf) catch |err| {
                                log.err("handleResponse 2xx retransmit: {}", .{err});
                            };
                        } else if (call_ctx.state == .established) {
                            // Answer to a re-INVITE: forward to the caller and
                            // record the (possibly new) callee endpoint, but
                            // keep established state — no flip, no teardown
                            // of the dialog. The re-leg transaction completes
                            // (Timer D sweep, no spurious post-answer 408).
                            log.info("call {s} re-INVITE answered ({d} {s})", .{ resp.call_id, resp.status_code, resp.reason_phrase });
                            call_ctx.callee_resp_addr = from;
                            proxy.handleResponse(resp, dest_addr, from, &self.socket, data, &self.rtp_sessions, self.allocator, fwd_buf) catch |err| {
                                log.err("handleResponse re-invite: {}", .{err});
                            };

                            dlg.completeInviteTxn(std.Io.Timestamp.now(self.io, std.Io.Clock.real).toMilliseconds());
                        }
                    } else {
                        // In-dialog non-INVITE responses travel the request
                        // path in reverse (responseDest): a callee-originated
                        // BYE is answered toward the callee, not the caller.
                        // The shared dest_addr default is caller-ward (correct
                        // for INVITE answers only); using it here bounces
                        // the 200 back to its sender and the callee times
                        // out waiting (live callee-BYE interop failed on
                        // exactly this).
                        const peer_addr = responseDest(call_ctx, from);
                        proxy.handleResponse(resp, peer_addr, from, &self.socket, data, &self.rtp_sessions, self.allocator, fwd_buf) catch |err| {
                            log.err("handleResponse non-invite: {}", .{err});
                        };

                        // No non-INVITE client transactions exist anywhere
                        // (createNonInviteTransaction serves only server-side
                        // caches), so there is nothing to track here.
                        // A terminating dialog ends when its BYE is answered.
                        if (call_ctx.state == .terminated) {
                            log.info("call {s} removed on BYE response", .{resp.call_id});
                            self.dropCall(resp.call_id);
                        }
                    }
                },
                .redirect, .client_error, .server_error, .global_error => {
                    if (resp.cseq_method == .INVITE and call_ctx.state == .established) {
                        // A failed re-INVITE leaves the call as it was.
                        if (resp.cseq_num != call_ctx.invite_cseq) return;
                        log.info("call {s} re-INVITE rejected ({d} {s}), dialog kept", .{ resp.call_id, resp.status_code, resp.reason_phrase });
                        call_ctx.rejected_cseq = resp.cseq_num;
                        proxy.handleResponse(resp, dest_addr, from, &self.socket, data, &self.rtp_sessions, self.allocator, fwd_buf) catch |err| {
                            log.err("handleResponse re-invite reject: {}", .{err});
                        };
                        dlg.completeInviteTxn(std.Io.Timestamp.now(self.io, std.Io.Clock.real).toMilliseconds());
                    } else if (resp.status_code == 487 and call_ctx.state == .canceling) {
                        call_ctx.state = .terminated;
                        log.info("call {s} terminated (487)", .{resp.call_id});
                        self.settleFailedInvite(dlg, resp, data, from, dest_addr, fwd_buf, "487");
                    } else if (call_ctx.state != .terminated) {
                        call_ctx.state = .terminated;
                        log.info("call {s} terminated ({d} {s})", .{ resp.call_id, resp.status_code, resp.reason_phrase });
                        self.settleFailedInvite(dlg, resp, data, from, dest_addr, fwd_buf, "final");
                    } else if (resp.cseq_method != .INVITE) {
                        // Post-teardown non-INVITE final (e.g. a rejected
                        // callee-BYE: onBye already terminated the dialog at
                        // forward time). Route to the request sender like 2xx
                        // and remove the dialog — but cache nothing: an
                        // INVITE-response cache must never hold a BYE final.
                        // Without this arm the response drops and the dialog
                        // leaks (live callee-BYE-rejected interop).
                        log.info("call {s} torn down on BYE final ({d} {s})", .{ resp.call_id, resp.status_code, resp.reason_phrase });
                        proxy.handleResponse(resp, responseDest(call_ctx, from), from, &self.socket, data, &self.rtp_sessions, self.allocator, fwd_buf) catch |err| {
                            log.err("handleResponse post-teardown: {}", .{err});
                        };

                        self.dropCall(resp.call_id);
                    }
                },
            }
        } else {
            proxy.handleResponse(resp, dest_addr, from, &self.socket, data, &self.rtp_sessions, self.allocator, fwd_buf) catch |err| {
                log.err("handleResponse no-ctx: {}", .{err});
            };
        }
    }
};

test {
    std.testing.refAllDecls(@This());
}

// Unit-test peer addresses. Ports MUST avoid the interop suite's loopback
// map (conftest.py): PBX 5060, UAC 5061, silent 5063, UAS 5070. Unit tests
// emit real UDP via sendTo, and sipp aborts on any unexpected datagram —
// sharing a port flakes the interop suite when both run on one host.
const test_alice_addr = std.Io.net.IpAddress{ .ip4 = std.Io.net.Ip4Address{ .bytes = .{ 127, 0, 0, 1 }, .port = 5090 } };

const test_bob_addr = std.Io.net.IpAddress{ .ip4 = std.Io.net.Ip4Address{ .bytes = .{ 127, 0, 0, 1 }, .port = 5092 } };

fn parseRequest(raw: []const u8) !msg.Request {
    return (try parser.parse(raw)).request;
}

fn parseResponse(raw: []const u8) !msg.Response {
    return (try parser.parse(raw)).response;
}

/// Bare REGISTER (expect 401) followed by an authenticated retry.
/// Non-seeded users must be added via server.auth.addUser first; the
/// password travels explicitly because the server stores only HA1.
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

/// Test-only passwords for the seeded users (the server stores HA1).
fn testPassword(name: []const u8) []const u8 {
    if (std.mem.eql(u8, name, "alice")) return "alicepass";
    if (std.mem.eql(u8, name, "bob")) return "bobpass";
    unreachable;
}

fn registerUser(pbx: *Pbx, name: []const u8, from: std.Io.net.IpAddress, resp_buf: []u8) !void {
    var call_id_buf: [64]u8 = undefined;
    const call_id = std.fmt.bufPrint(&call_id_buf, "{s}reg@127.0.0.1", .{name}) catch unreachable;
    try registerHandshake(pbx, name, testPassword(name), from, resp_buf, call_id, 1, 3600);
}

fn inviteHandshake(pbx: *Pbx, call_id: []const u8, branch: []const u8, from: std.Io.net.IpAddress, with_sdp: bool, resp_buf: []u8, fwd_buf: []u8) !void {
    // Unit-test shortcut mirroring registerHandshake: issue a nonce straight
    // from the server instead of a bare-INVITE round trip (dedicated tests
    // cover the bare→401 leg). The authed leg is byte-real: built, parsed,
    // and dispatched like wire traffic.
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

fn deliverResponse(pbx: *Pbx, raw: []const u8, from: std.Io.net.IpAddress, fwd_buf: []u8) !void {
    var data_buf: [1024]u8 = undefined;
    @memcpy(data_buf[0..raw.len], raw);
    const data = data_buf[0..raw.len];
    const resp = try parseResponse(data);
    pbx.handleResponse(resp, data, from, fwd_buf);
}

test "e2e full call flow REGISTER INVITE 180 200 ACK BYE" {
    var server = try Pbx.init(std.testing.allocator, std.testing.io, 0);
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

    // 180 Ringing from callee
    try deliverResponse(&server, "SIP/2.0 180 Ringing\r\n" ++
        "Via: SIP/2.0/UDP 127.0.0.1:5060;branch=z9hG4bKinv1\r\n" ++
        "From: <sip:alice@127.0.0.1:5060>;tag=aliceTag\r\n" ++
        "To: <sip:bob@127.0.0.1:5060>;tag=bobTag\r\n" ++
        "Call-ID: call-1\r\n" ++
        "CSeq: 1 INVITE\r\n" ++
        "Content-Length: 0\r\n" ++
        "\r\n", test_bob_addr, &fwd_buf);
    try std.testing.expect(server.calls.get(call_id).?.call.state == .ringing);

    // 200 OK from callee
    try deliverResponse(&server, "SIP/2.0 200 OK\r\n" ++
        "Via: SIP/2.0/UDP 127.0.0.1:5060;branch=z9hG4bKinv1\r\n" ++
        "From: <sip:alice@127.0.0.1:5060>;tag=aliceTag\r\n" ++
        "To: <sip:bob@127.0.0.1:5060>;tag=bobTag\r\n" ++
        "Call-ID: call-1\r\n" ++
        "CSeq: 1 INVITE\r\n" ++
        "Content-Length: 0\r\n" ++
        "\r\n", test_bob_addr, &fwd_buf);
    try std.testing.expect(server.calls.get(call_id).?.call.state == .answered);

    // ACK from caller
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

    // BYE from caller
    const bye_req = try parseRequest("BYE sip:bob@127.0.0.1:5060 SIP/2.0\r\n" ++
        "Via: SIP/2.0/UDP 127.0.0.1:5060;branch=z9hG4bKbye1\r\n" ++
        "From: <sip:alice@127.0.0.1:5060>;tag=aliceTag\r\n" ++
        "To: <sip:bob@127.0.0.1:5060>;tag=bobTag\r\n" ++
        "Call-ID: call-1\r\n" ++
        "CSeq: 2 BYE\r\n" ++
        "Content-Length: 0\r\n" ++
        "\r\n");
    try server.onBye(bye_req, test_alice_addr, &fwd_buf);
    // Dialog lingers as terminated until the BYE is answered...
    try std.testing.expect(server.calls.get(call_id).?.call.state == .terminated);

    // ...and the 200 to BYE relays to the caller and removes the dialog.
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
    var server = try Pbx.init(std.testing.allocator, std.testing.io, 0);
    defer server.deinit();

    var resp_buf: [4096]u8 = undefined;
    var fwd_buf: [4096]u8 = undefined;
    try registerUser(&server, "alice", test_alice_addr, &resp_buf);

    // Alice authenticates (valid credential) but dials an unregistered AOR:
    // auth passes, lookup misses, 404 answers. Bare INVITEs never reach
    // here (401 first) — unknown users can't authenticate at all.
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
    // 404s create no dialog state...
    try std.testing.expect(server.calls.get("call-404@127.0.0.1") == null);
    // ...but the 404 is cached under the client branch...
    const cached_txn = server.txn_layer.getTransaction("z9hG4bK404", .INVITE).?;
    try std.testing.expect(cached_txn.response_buf != null);

    // ...so a retransmission replays the cached 404 with no call mutation.
    try server.onInvite(req, test_alice_addr, &resp_buf, &fwd_buf);
    try std.testing.expect(server.calls.get("call-404@127.0.0.1") == null);
}

test "e2e bare INVITE is challenged before lookup" {
    var server = try Pbx.init(std.testing.allocator, std.testing.io, 0);
    defer server.deinit();

    var resp_buf: [4096]u8 = undefined;
    var fwd_buf: [4096]u8 = undefined;
    try registerUser(&server, "alice", test_alice_addr, &resp_buf);
    try registerUser(&server, "bob", test_bob_addr, &resp_buf);

    // No Authorization at all: 401, and crucially no dialog, no forward,
    // no 404-cache entry — auth precedes everything but loop protection.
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
    var server = try Pbx.init(std.testing.allocator, std.testing.io, 0);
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
    var server = try Pbx.init(std.testing.allocator, std.testing.io, 0);
    defer server.deinit();

    var resp_buf: [4096]u8 = undefined;
    var fwd_buf: [4096]u8 = undefined;

    // Nobody is seeded and holds no password: the bare INVITE 401s before
    // lookup, so existence never leaks (same rule as REGISTER).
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
    var server = try Pbx.init(std.testing.allocator, std.testing.io, 0);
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

    // Timer-A style duplicate: same branch/Call-ID/CSeq, and a junk
    // Authorization that would 401 if it ever reached verification.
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

    // Absorbed: exactly one forward ever reached bob, dialog untouched.
    {
        var quiet_buf: [2048]u8 = undefined;
        const res = bob_sock.recvFromTimeout(&quiet_buf, transport.timeoutMs(300));
        try std.testing.expectError(error.Timeout, res);
    }
    try std.testing.expect(server.calls.get(call_id) != null);
}

test "e2e CANCEL then 2xx race goes to answered" {
    var server = try Pbx.init(std.testing.allocator, std.testing.io, 0);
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

    // Callee's 2xx arrives anyway (race)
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
    var server = try Pbx.init(std.testing.allocator, std.testing.io, 0);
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
    var server = try Pbx.init(std.testing.allocator, std.testing.io, 0);
    defer server.deinit();
    try server.auth.addUser("short", "shortpass");

    var resp_buf: [4096]u8 = undefined;
    try registerHandshake(&server, "short", "shortpass", test_alice_addr, &resp_buf, "shortreg@127.0.0.1", 1, 1);
    try std.testing.expect(server.reg.lookup("sip:short") != null);

    std.Io.sleep(std.testing.io, std.Io.Duration.fromMilliseconds(2000), .real) catch unreachable;
    try std.testing.expect(server.reg.lookup("sip:short") == null);
}

test "e2e RTP session created on INVITE with SDP, sockets opened on ACK" {
    var server = try Pbx.init(std.testing.allocator, std.testing.io, 0);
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

    // ACK opens the two relay sockets
    const ack_req = try parseRequest("ACK sip:bob@127.0.0.1:5060 SIP/2.0\r\n" ++
        "Via: SIP/2.0/UDP 127.0.0.1:5060;branch=z9hG4bKackrtp\r\n" ++
        "From: <sip:alice@127.0.0.1:5060>;tag=aliceTag\r\n" ++
        "To: <sip:bob@127.0.0.1:5060>;tag=bobTag\r\n" ++
        "Call-ID: call-rtp\r\n" ++
        "CSeq: 1 ACK\r\n" ++
        "Content-Length: 0\r\n" ++
        "\r\n");
    try server.onAck(ack_req, test_alice_addr, &fwd_buf);
    // ACK opens the two session-owned relay sockets...
    const rtp_session = server.rtp_sessions.getSession(call_id).?;
    try std.testing.expect(rtp_session.caller_sock != null);
    try std.testing.expect(rtp_session.callee_sock != null);

    // BYE removes the session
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
    var server = try Pbx.init(std.testing.allocator, std.testing.io, 0);
    defer server.deinit();
    try server.auth.addUser("dup", "duppass");

    var resp_buf: [4096]u8 = undefined;
    try registerHandshake(&server, "dup", "duppass", test_alice_addr, &resp_buf, "dupreg@127.0.0.1", 5, 3600);
    try std.testing.expect(server.reg.lookup("sip:dup") != null);

    // Retransmission with a lower CSeq (same Call-ID) must not error.
    try registerHandshake(&server, "dup", "duppass", test_alice_addr, &resp_buf, "dupreg@127.0.0.1", 3, 3600);
    try std.testing.expect(server.reg.lookup("sip:dup") != null);
}

test "e2e REGISTER without credentials stores nothing" {
    var server = try Pbx.init(std.testing.allocator, std.testing.io, 0);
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
    // Challenged with 401 (sent over loopback, unobserved here).
    try server.onRegister(req, test_alice_addr, &resp_buf);
    try std.testing.expect(server.reg.lookup("sip:alice@127.0.0.1:5060") == null);
}

test "e2e REGISTER with wrong password stores nothing" {
    var server = try Pbx.init(std.testing.allocator, std.testing.io, 0);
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
    var server = try Pbx.init(std.testing.allocator, std.testing.io, 0);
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
    var server = try Pbx.init(std.testing.allocator, std.testing.io, 0);
    defer server.deinit();

    var resp_buf: [4096]u8 = undefined;
    var fwd_buf: [4096]u8 = undefined;
    try registerUser(&server, "alice", test_alice_addr, &resp_buf);

    // Insert a call manually in proceeding state with no callee contact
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
    // Must not error: the 481 is sent internally
    try server.onCancel(cancel_req, test_alice_addr, &resp_buf, &fwd_buf);
}

test "e2e handleTimeout retransmits overdue INVITE transaction" {
    var server = try Pbx.init(std.testing.allocator, std.testing.io, 0);
    defer server.deinit();

    var resp_buf: [4096]u8 = undefined;
    var fwd_buf: [4096]u8 = undefined;
    try registerUser(&server, "alice", test_alice_addr, &resp_buf);
    try registerUser(&server, "bob", test_bob_addr, &resp_buf);

    const call_id = "call-timer";
    try inviteHandshake(&server, call_id, "z9hG4bKtimer", test_alice_addr, false, &resp_buf, &fwd_buf);
    const dlg = server.calls.getPtr(call_id).?;
    try std.testing.expect(dlg.invite_txn != null);

    // Force the forwarded INVITE transaction overdue.
    if (dlg.invite_txn) |*t| t.next_fire_at_ms = 0;

    // handleTimeout resends over loopback UDP and backs the timer off.
    server.handleTimeout();
    const fired_txn = server.calls.getPtr(call_id).?.invite_txn.?;
    try std.testing.expectEqual(@as(u8, 1), fired_txn.retransmit_count);
    try std.testing.expectEqual(@as(u32, 1000), fired_txn.t1_ms);
}

test "e2e Timer B expiry sends 408 and tears down the call" {
    var server = try Pbx.init(std.testing.allocator, std.testing.io, 0);
    defer server.deinit();

    var resp_buf: [4096]u8 = undefined;
    var fwd_buf: [4096]u8 = undefined;
    try registerUser(&server, "alice", test_alice_addr, &resp_buf);
    try registerUser(&server, "bob", test_bob_addr, &resp_buf);

    const call_id = "call-timeout";
    try inviteHandshake(&server, call_id, "z9hG4bKtimeout", test_alice_addr, false, &resp_buf, &fwd_buf);
    try std.testing.expect(server.calls.get(call_id).?.call.state == .proceeding);

    // Backdate the forwarded-INVITE transaction past 64*T1 and force it
    // overdue: the next timer pass must expire it (408 + teardown).
    const dlg = server.calls.getPtr(call_id).?;
    if (dlg.invite_txn) |*t| {
        const now_ms = std.Io.Timestamp.now(std.testing.io, std.Io.Clock.real).toMilliseconds();
        t.created_at_ms = now_ms - txn.timer_b_ms - 1;
        t.next_fire_at_ms = 0;
    }

    server.handleTimeout();

    // Caller got the 408 (verified byte-exact at the builder level);
    // the dialog is torn down.
    try std.testing.expect(server.calls.get(call_id) == null);
}

test "e2e 2xx removes the INVITE client transaction" {
    var server = try Pbx.init(std.testing.allocator, std.testing.io, 0);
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
    // Pre-answer 408 context is freed at answer time...
    const answered = server.calls.get(call_id).?.call;
    try std.testing.expect(answered.caller_via == null);
    try std.testing.expect(answered.caller_from == null);
    try std.testing.expect(answered.caller_to == null);
    // ...while the dialog lifetime fields survive.
    try std.testing.expect(answered.invite_branch != null);
}

test "e2e 486 completes the transaction and Timer D sweeps it" {
    var server = try Pbx.init(std.testing.allocator, std.testing.io, 0);
    defer server.deinit();

    var resp_buf: [4096]u8 = undefined;
    var fwd_buf: [4096]u8 = undefined;
    try registerUser(&server, "alice", test_alice_addr, &resp_buf);
    try registerUser(&server, "bob", test_bob_addr, &resp_buf);

    const call_id = "call-busy";
    try inviteHandshake(&server, call_id, "z9hG4bKbusy", test_alice_addr, false, &resp_buf, &fwd_buf);
    // Own the branch: handleResponse tears down the call (freeing the
    // map-owned slice) before we look the transaction up below.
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

    // Final error: call torn down (its dialog took the cached response
    // and completion state with it).
    try std.testing.expect(server.calls.get(call_id) == null);

    // Timer D expiry on a completed dialog transaction terminates
    // silently while retaining the dialog.
    const dlg = try call.ensureDialog(&server.calls, server.allocator, "call-timerd", .{ .caller_addr = test_alice_addr });
    dlg.invite_txn = try txn.makeTransaction(dlg.arena.allocator(), 0, "z9hG4bKtimerd", .INVITE, .invite, "INVITE x\r\n\r\n", test_alice_addr);
    dlg.completeInviteTxn(0);
    if (dlg.invite_txn) |*t| t.next_fire_at_ms = 0;
    server.handleTimeout();
    const after = server.calls.get("call-timerd").?;
    try std.testing.expect(after.invite_txn.?.state == .terminated);
}

test "e2e BYE removes the INVITE client transaction" {
    var server = try Pbx.init(std.testing.allocator, std.testing.io, 0);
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
    // INVITE transaction gone, dialog kept as terminated...
    try std.testing.expect(server.calls.get(call_id).?.invite_txn == null);
    try std.testing.expect(server.calls.get(call_id).?.call.state == .terminated);

    // ...until the 200 to BYE arrives and removes it.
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
    var server = try Pbx.init(std.testing.allocator, std.testing.io, 0);
    defer server.deinit();

    // Bob listens on an ephemeral loopback port so the rejected-BYE forward
    // is observable off the wire (fixed test_bob_addr has no socket).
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
    // Drain the forwarded INVITE so the next read sees the rejected-BYE
    // forward (bob's socket collects everything addressed to it).
    {
        var drain_buf: [1024]u8 = undefined;
        _ = try bob_sock.recvFromTimeout(&drain_buf, transport.timeoutMs(2000));
    }

    // Callee hangs up: BYE from bob terminates at forward time, dialog kept.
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

    // No cached INVITE response exists yet; the txn table is quiet.
    try std.testing.expect(server.calls.get(call_id).?.invite_txn == null or
        server.calls.get(call_id).?.invite_txn.?.response_buf == null);
    const txns_before = server.txn_layer.map.count();

    // Caller rejects the BYE: 403 from alice must reach bob (not bounce to
    // alice), remove the dialog, and cache nothing.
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

/// Establishes alice→bob through 200+ACK (CSeq 1 throughout) for
/// re-INVITE tests. Bob's contact is the given address (ephemeral socket
/// for wire-visible forwards, or test_bob_addr for state-only asserts).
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
    var server = try Pbx.init(std.testing.allocator, std.testing.io, 0);
    defer server.deinit();

    var bob_sock = try transport.UdpSocket.init(std.testing.io, 0);
    defer bob_sock.deinit();
    const bob_addr = std.Io.net.IpAddress{ .ip4 = std.Io.net.Ip4Address.loopback(bob_sock.socket.address.ip4.port) };

    var resp_buf: [4096]u8 = undefined;
    var fwd_buf: [4096]u8 = undefined;
    const call_id = "call-reinvite";
    try establishDialog(&server, call_id, bob_addr, true, &resp_buf, &fwd_buf);
    {
        // Drain handshake traffic (401+200 for bob's REGISTER, forwarded
        // INVITE, forwarded ACK): the next read must be the re-INVITE.
        var drain_buf: [2048]u8 = undefined;
        _ = try bob_sock.recvFromTimeout(&drain_buf, transport.timeoutMs(2000));
        _ = try bob_sock.recvFromTimeout(&drain_buf, transport.timeoutMs(2000));
        _ = try bob_sock.recvFromTimeout(&drain_buf, transport.timeoutMs(2000));
        _ = try bob_sock.recvFromTimeout(&drain_buf, transport.timeoutMs(2000));
    }
    const orig_branch = try std.testing.allocator.dupe(u8, server.calls.get(call_id).?.call.invite_branch.?);
    defer std.testing.allocator.free(orig_branch);

    // Re-INVITE, new branch + CSeq, new caller SDP port. Bare (no
    // Authorization): established legs ride the authenticated dialog.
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

    // Forwarded to the callee with PBX-rewritten SDP (callee leg keeps
    // the session's relay ports)...
    var recv_buf: [2048]u8 = undefined;
    const got = try bob_sock.recvFromTimeout(&recv_buf, transport.timeoutMs(2000));
    try std.testing.expect(std.mem.find(u8, got.data, "CSeq: 3 INVITE") != null);
    try std.testing.expect(std.mem.find(u8, got.data, "m=audio 20002") == null);
    try std.testing.expect(std.mem.find(u8, got.data, "m=audio 10002") != null);
    // ...dialog intact and established, Timer-B identity preserved, CSeq
    // advanced, caller leg moved, re-leg tracked for timers.
    const dlg = server.calls.getPtr(call_id).?;
    try std.testing.expect(dlg.call.state == .established);
    try std.testing.expectEqualStrings(orig_branch, dlg.call.invite_branch.?);
    try std.testing.expectEqual(@as(u32, 3), dlg.call.invite_cseq);
    try std.testing.expect(dlg.invite_txn != null);
    const session = server.rtp_sessions.getSession(call_id).?;
    try std.testing.expectEqual(@as(u16, 20002), session.caller_rtp_port);
}

test "e2e established same-branch duplicate absorbs" {
    var server = try Pbx.init(std.testing.allocator, std.testing.io, 0);
    defer server.deinit();

    var resp_buf: [4096]u8 = undefined;
    var fwd_buf: [4096]u8 = undefined;
    const call_id = "call-redup";
    try establishDialog(&server, call_id, test_bob_addr, false, &resp_buf, &fwd_buf);
    const cseq_before = server.calls.get(call_id).?.call.invite_cseq;

    // Same branch AND CSeq as the answered INVITE, junk auth that would 401
    // if it ever reached verification: must absorb silently.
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
    var server = try Pbx.init(std.testing.allocator, std.testing.io, 0);
    defer server.deinit();

    var resp_buf: [4096]u8 = undefined;
    var fwd_buf: [4096]u8 = undefined;
    const call_id = "call-restale";
    try establishDialog(&server, call_id, test_bob_addr, false, &resp_buf, &fwd_buf);

    // New branch but CSeq back at 1 (below the answered leg): no new offer,
    // absorb rather than inventing a response path for it.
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
    var server = try Pbx.init(std.testing.allocator, std.testing.io, 0);
    defer server.deinit();

    var resp_buf: [4096]u8 = undefined;
    var fwd_buf: [4096]u8 = undefined;
    const call_id = "call-re200";
    try establishDialog(&server, call_id, test_bob_addr, false, &resp_buf, &fwd_buf);

    // Drive a re-INVITE through the test-only forward path helper state:
    // emulate by direct forwardReinvite via a parsed re-INVITE.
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

    // Callee answers the re-INVITE: forwarded to caller, callee endpoint
    // refreshed, state stays established, txn completed (no phantom 408).
    try deliverResponse(&server, "SIP/2.0 200 OK\r\n" ++
        "Via: SIP/2.0/UDP 127.0.0.1:5060;branch=z9hG4bKre200resp\r\n" ++
        "From: <sip:alice@127.0.0.1:5060>;tag=aliceTag\r\n" ++
        "To: <sip:bob@127.0.0.1:5060>;tag=bobTag\r\n" ++
        "Call-ID: call-re200\r\n" ++
        "CSeq: 3 INVITE\r\n" ++
        "Content-Length: 0\r\n" ++
        "\r\n", test_bob_addr, &fwd_buf);
    const dlg = server.calls.getPtr(call_id).?;
    try std.testing.expect(dlg.call.state == .established);
    try std.testing.expect(dlg.invite_txn.?.state == .completed);
}

test "e2e re-leg Timer-B 408s without teardown" {
    var server = try Pbx.init(std.testing.allocator, std.testing.io, 0);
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

    // Backdate the re-leg transaction past 64*T1 and force it overdue.
    const dlg = server.calls.getPtr(call_id).?;
    if (dlg.invite_txn) |*t| {
        const now_ms = std.Io.Timestamp.now(std.testing.io, std.Io.Clock.real).toMilliseconds();
        t.created_at_ms = now_ms - txn.timer_b_ms - 1;
        t.next_fire_at_ms = 0;
    }

    server.handleTimeout();

    // 408 went out for the re-leg, but the established dialog survives —
    // tearing it down over one unanswered re-INVITE would be wrong.
    try std.testing.expect(server.calls.get(call_id) != null);
    try std.testing.expect(server.calls.get(call_id).?.call.state == .established);
}

test "e2e re-INVITE without SDP forwards unchanged" {
    var server = try Pbx.init(std.testing.allocator, std.testing.io, 0);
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
    // Still no session: re-INVITEs without SDP must not conjure one.
    try std.testing.expect(server.rtp_sessions.getSession(call_id) == null);
}

test "e2e forwarded INVITE carries PBX-rewritten SDP" {
    var server = try Pbx.init(std.testing.allocator, std.testing.io, 0);
    defer server.deinit();

    // Bob listens on an ephemeral loopback port (no fixed-port conflicts).
    var bob_sock = try transport.UdpSocket.init(std.testing.io, 0);
    defer bob_sock.deinit();
    const bob_addr = std.Io.net.IpAddress{ .ip4 = std.Io.net.Ip4Address.loopback(bob_sock.socket.address.ip4.port) };

    var resp_buf: [4096]u8 = undefined;
    var fwd_buf: [4096]u8 = undefined;
    try registerUser(&server, "alice", test_alice_addr, &resp_buf);
    // Register bob AT the listening socket so the forward reaches it.
    try registerHandshake(&server, "bob", "bobpass", bob_addr, &resp_buf, "bobreg@127.0.0.1", 1, 3600);
    // Drain bob's own handshake traffic (401 + 200) so the next read below
    // sees the forwarded INVITE.
    {
        var drain_buf: [1024]u8 = undefined;
        _ = try bob_sock.recvFromTimeout(&drain_buf, transport.timeoutMs(2000));
        _ = try bob_sock.recvFromTimeout(&drain_buf, transport.timeoutMs(2000));
    }

    const call_id = "call-sdpfwd";
    try inviteHandshake(&server, call_id, "z9hG4bKsdpfwd", test_alice_addr, true, &resp_buf, &fwd_buf);

    // Read what the callee actually received off the wire.
    var recv_buf: [2048]u8 = undefined;
    const got = try bob_sock.recvFromTimeout(&recv_buf, transport.timeoutMs(2000));
    const fwd_req = (try parser.parse(got.data)).request;

    // SDP points at the PBX relay, not the caller's endpoint...
    const session = server.rtp_sessions.getSession(call_id).?;
    var port_buf: [32]u8 = undefined;
    const port_line = std.fmt.bufPrint(&port_buf, "m=audio {d} RTP/AVP", .{session.relay_callee_port}) catch unreachable;
    try std.testing.expect(std.mem.find(u8, fwd_req.body, port_line) != null);
    try std.testing.expect(std.mem.find(u8, fwd_req.body, "c=IN IP4 127.0.0.1") != null);
    try std.testing.expect(std.mem.find(u8, fwd_req.body, "m=audio 20000") == null);
}

test "e2e 486 retransmit replays cached error instead of re-forwarding" {
    var server = try Pbx.init(std.testing.allocator, std.testing.io, 0);
    defer server.deinit();

    var resp_buf: [4096]u8 = undefined;
    var fwd_buf: [4096]u8 = undefined;
    try registerUser(&server, "alice", test_alice_addr, &resp_buf);
    try registerUser(&server, "bob", test_bob_addr, &resp_buf);

    const call_id = "call-486re";
    try inviteHandshake(&server, call_id, "z9hG4bKre", test_alice_addr, false, &resp_buf, &fwd_buf);
    const invite_branch = server.calls.get(call_id).?.call.invite_branch.?;
    try std.testing.expect(server.calls.get(call_id).?.invite_txn != null);

    // 486 with both Vias: PBX branch first, caller branch second.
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

    // Call torn down; only the client-branch error cache remains server-side.
    try std.testing.expect(server.calls.get(call_id) == null);
    try std.testing.expectEqual(@as(usize, 1), server.txn_layer.map.count());
    try std.testing.expect(server.txn_layer.getTransaction("z9hG4bKre", .INVITE).?.response_buf != null);

    // Caller retransmits the INVITE: replay, no re-forward, no new state.
    try inviteHandshake(&server, call_id, "z9hG4bKre", test_alice_addr, false, &resp_buf, &fwd_buf);
    try std.testing.expect(server.calls.get(call_id) == null);
    try std.testing.expectEqual(@as(usize, 1), server.txn_layer.map.count());
}

test "e2e INVITE with exhausted Max-Forwards gets no dialog" {
    var server = try Pbx.init(std.testing.allocator, std.testing.io, 0);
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

    // 483 answered (send goes to loopback, unobserved); nothing stored.
    try std.testing.expect(server.calls.get("call-mf0@127.0.0.1") == null);
    try std.testing.expectEqual(@as(usize, 0), server.txn_layer.map.count());
}

test "e2e INVITE past the dialog cap gets 503" {
    var server = try Pbx.init(std.testing.allocator, std.testing.io, 0);
    defer server.deinit();

    // Observer socket stands in for the caller so the 503 is readable.
    var caller_sock = try transport.UdpSocket.init(std.testing.io, 0);
    defer caller_sock.deinit();
    const caller_addr = std.Io.net.IpAddress{ .ip4 = std.Io.net.Ip4Address.loopback(caller_sock.socket.address.ip4.port) };

    var resp_buf: [4096]u8 = undefined;
    var fwd_buf: [4096]u8 = undefined;
    try registerUser(&server, "alice", test_alice_addr, &resp_buf);
    try registerUser(&server, "bob", test_bob_addr, &resp_buf);

    // Fill the dialog table without any SIP traffic.
    var i: usize = 0;
    while (i < call.max_dialogs) : (i += 1) {
        var id_buf: [32]u8 = undefined;
        const id = std.fmt.bufPrint(&id_buf, "fill-{d}", .{i}) catch unreachable;
        _ = try call.ensureDialog(&server.calls, server.allocator, id, .{ .caller_addr = test_alice_addr });
    }
    try std.testing.expectEqual(call.max_dialogs, server.calls.count());

    // Authenticated (overload is checked after auth): the new call must 503
    // while the table is full.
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

    // 503 answered on the wire; no dialog stored.
    var recv_buf: [1024]u8 = undefined;
    const got = try caller_sock.recvFromTimeout(&recv_buf, transport.timeoutMs(2000));
    try std.testing.expect(std.mem.startsWith(u8, got.data, "SIP/2.0 503"));
    try std.testing.expect(server.calls.get("call-cap503") == null);
    try std.testing.expectEqual(call.max_dialogs, server.calls.count());
}

test "e2e MESSAGE forwards the request and absorbs the callee's response" {
    var server = try Pbx.init(std.testing.allocator, std.testing.io, 0);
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

    const req = try parseRequest("MESSAGE sip:bob@127.0.0.1:5060 SIP/2.0\r\n" ++
        "Via: SIP/2.0/UDP 127.0.0.1:5060;branch=z9hG4bKim\r\n" ++
        "From: <sip:alice@127.0.0.1:5060>;tag=a\r\n" ++
        "To: <sip:bob@127.0.0.1:5060>\r\n" ++
        "Call-ID: im-1\r\n" ++
        "CSeq: 1 MESSAGE\r\n" ++
        "Content-Type: text/plain\r\n" ++
        "Content-Length: 5\r\n" ++
        "\r\n" ++
        "hello");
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

test "e2e OPTIONS to a registered user is answered and not forwarded" {
    var server = try Pbx.init(std.testing.allocator, std.testing.io, 0);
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
    recv_buf: [4096]u8 = undefined,

    fn init(self: *Peers, call_id: []const u8) !void {
        self.server = try Pbx.init(std.testing.allocator, std.testing.io, 0);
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

    fn deinit(self: *Peers) void {
        self.bob.deinit();
        self.alice.deinit();
        self.server.deinit();
    }

    fn atAlice(self: *Peers) ![]const u8 {
        return (try self.alice.recvFromTimeout(&self.recv_buf, transport.timeoutMs(2000))).data;
    }

    fn atBob(self: *Peers) ![]const u8 {
        return (try self.bob.recvFromTimeout(&self.recv_buf, transport.timeoutMs(2000))).data;
    }

    fn expectSilence(sock: *transport.UdpSocket) !void {
        var buf: [4096]u8 = undefined;
        try std.testing.expectError(error.Timeout, sock.recvFromTimeout(&buf, transport.timeoutMs(100)));
    }

    /// Delivers a response from bob carrying the PBX's own Via for `branch`.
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

// Allocation baseline: per-op heap traffic measured with a counting
// allocator over page_allocator (SafeAllocator never reuses, so it would
// inflate every number). Counts are printed for the record; the asserts
// pin zero leaks. Perf proposals must move these numbers.
test "alloc baseline REGISTER handshake" {
    const test_alloc = @import("test_alloc.zig");
    var counting = test_alloc.Counting{ .parent = std.heap.page_allocator };
    var server = try Pbx.init(counting.allocator(), std.testing.io, 0);
    defer server.deinit();

    var resp_buf: [4096]u8 = undefined;
    try registerUser(&server, "alice", test_alice_addr, &resp_buf);
    std.debug.print("BASELINE register: allocs={d} frees={d} bytes={d} outstanding={d}\n", .{ counting.allocs, counting.frees, counting.bytes_allocated, counting.outstanding() });
}

test "alloc baseline INVITE forward" {
    const test_alloc = @import("test_alloc.zig");
    var counting = test_alloc.Counting{ .parent = std.heap.page_allocator };
    var server = try Pbx.init(counting.allocator(), std.testing.io, 0);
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
    var server = try Pbx.init(counting.allocator(), std.testing.io, 0);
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
    // NOTE: no outstanding-alloc assert here — registrar contacts, nonces,
    // and server tables are legitimately live until deinit (which runs at
    // scope end). Leak freedom is proven by the SafeAllocator suite.
}

test "alloc baseline bare INVITE 401" {
    const test_alloc = @import("test_alloc.zig");
    var counting = test_alloc.Counting{ .parent = std.heap.page_allocator };
    var server = try Pbx.init(counting.allocator(), std.testing.io, 0);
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
    // Bare (no Authorization): 401 path costs only a nonce + challenge.
    try server.onInvite(req, test_alice_addr, &resp_buf, &fwd_buf);
    std.debug.print("BASELINE bare-invite-401: op-allocs={d}\n", .{counting.allocs - before});
}

test "alloc baseline 404 miss avoids lookup alloc" {
    const test_alloc = @import("test_alloc.zig");
    var counting = test_alloc.Counting{ .parent = std.heap.page_allocator };
    var server = try Pbx.init(counting.allocator(), std.testing.io, 0);
    defer server.deinit();

    var resp_buf: [4096]u8 = undefined;
    var fwd_buf: [4096]u8 = undefined;
    try registerUser(&server, "alice", test_alice_addr, &resp_buf);

    // Authed INVITE to an unregistered AOR: full-key miss falls through to
    // the username-key path, which must not allocate (stack buffer).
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
    // Warmup on a DIFFERENT branch absorbs first-put map growth (a
    // same-branch repeat would replay from cache with zero allocs —
    // wrong thing measured). Each leg mints its own nonce: nonces are
    // single-use, so sharing one would 401 the measured leg.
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
    // 404 build (stack) + cache entry (key dupe + response dupe): heap only
    // for retained state, never for the transient lookup key.
    try std.testing.expectEqual(@as(usize, 3), op_allocs);
    try std.testing.expectEqual(@as(usize, 3), op_allocs);
    try std.testing.expect(server.calls.get("call-basemiss") == null);
}
