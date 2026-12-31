//! Call state machine and in-memory call context storage.

const std = @import("std");
const testing = std.testing;

const msg = @import("sip/message.zig");
const txn = @import("sip/transaction.zig");

const log = std.log.scoped(.call);

/// Lifecycle phase of a SIP dialog.
pub const CallState = enum {
    /// INVITE received, no ringing yet.
    proceeding,
    ringing,
    /// Callee sent a 2xx; the ACK is pending.
    answered,
    /// The ACK arrived.
    established,
    /// CANCEL sent, final response pending.
    canceling,
    /// Over; kept until the BYE response or replacement.
    terminated,
};

/// How long an answered call may wait for its ACK (64*T1).
pub const ack_timeout_ms: i64 = txn.timer_b_ms;
/// An established call with no audio and no SIP for this long is abandoned.
pub const idle_timeout_ms: i64 = 30 * 60 * 1000;

/// The media endpoint an SDP offered.
pub const Offer = struct { port: u16, payload_type: u7 };

/// What a forwarded session refresh request asked for (RFC 4028).
pub const Timer = struct {
    interval_s: u32,
    /// The sender lists `timer` in `Supported`.
    supported: bool,
};

/// The latest re-INVITE or UPDATE on a dialog, from either side. Slices are
/// owned by the dialog arena.
pub const Reinvite = struct {
    method: msg.Method = .INVITE,
    timer: ?Timer = null,
    from_callee: bool,
    cseq: u32,
    /// The PBX's Via branch on the forwarded request.
    branch: []const u8,
    /// Where the request came from; the answer goes back there.
    sender: std.Io.net.IpAddress,
    /// Via, From and To of the request, for a 408.
    via: []const u8,
    from: []const u8,
    to: []const u8,
    /// Applied to the relay only if the other side accepts.
    offer: ?Offer,
    outcome: enum { pending, accepted, failed } = .pending,
};

/// Per-dialog context used to route ACK/BYE/CANCEL between caller and callee.
pub const Call = struct {
    /// Current lifecycle phase.
    state: CallState = .proceeding,
    /// Source address of the caller's INVITE.
    caller_addr: std.Io.net.IpAddress,
    /// Callee's registered contact address.
    callee_contact_addr: ?std.Io.net.IpAddress = null,
    /// Address the callee's responses come from.
    callee_resp_addr: ?std.Io.net.IpAddress = null,
    /// Via branch of the original forwarded INVITE; re-INVITEs do not replace it.
    invite_branch: ?[]const u8 = null,
    /// Owned copy of the INVITE's Via, for a 408. Null until forwarded.
    caller_via: ?[]u8 = null,
    /// Owned copy of the INVITE's From, for a 408.
    caller_from: ?[]u8 = null,
    /// Owned copy of the INVITE's To, for a 408.
    caller_to: ?[]u8 = null,
    /// Highest INVITE CSeq from the caller. Each side numbers its own requests.
    invite_cseq: u32 = 0,
    /// Where the BYE was forwarded; its response may come from there.
    bye_peer: ?std.Io.net.IpAddress = null,
    /// When to drop the dialog if the BYE is never answered (ms).
    bye_deadline_ms: ?i64 = null,
    /// Last audio or SIP from either party once answered (ms).
    last_activity_ms: i64 = 0,
    /// Highest INVITE CSeq from the callee, or 0.
    callee_cseq: u32 = 0,
    reinvite: ?Reinvite = null,
    /// What the initial INVITE asked for.
    invite_timer: ?Timer = null,
    /// When the session expires unless refreshed (ms); null without a timer.
    session_deadline_ms: ?i64 = null,
    /// CSeq of each side's last failed re-INVITE, or 0. The PBX ACKs failures
    /// itself, so that side's ACK for it is not forwarded.
    caller_rejected_cseq: u32 = 0,
    callee_rejected_cseq: u32 = 0,

    /// Reports whether `from` is the caller. In-dialog requests are
    /// unauthenticated, so the source address identifies the sender.
    pub fn isCaller(self: *const Call, from: std.Io.net.IpAddress) bool {
        return addressEqual(from, self.caller_addr);
    }

    /// When the dialog should be dropped if nothing more happens, or null if
    /// another timer covers its state.
    pub fn deadline(self: *const Call) ?i64 {
        if (self.bye_deadline_ms) |at| return at;
        return switch (self.state) {
            .answered => self.last_activity_ms + ack_timeout_ms,
            .established => @min(
                self.last_activity_ms + idle_timeout_ms,
                self.session_deadline_ms orelse std.math.maxInt(i64),
            ),
            else => null,
        };
    }

    /// Reports whether a response from `from` belongs to this dialog.
    pub fn expectsResponseFrom(self: *const Call, from: std.Io.net.IpAddress) bool {
        if (self.bye_peer) |a| if (addressEqual(from, a)) return true;
        return self.isParty(from);
    }

    /// Caller, or the callee at its registered or responding address.
    pub fn isParty(self: *const Call, from: std.Io.net.IpAddress) bool {
        if (self.isCaller(from)) return true;
        if (self.callee_contact_addr) |a| if (addressEqual(from, a)) return true;
        if (self.callee_resp_addr) |a| if (addressEqual(from, a)) return true;
        return false;
    }
};

/// Call state plus its INVITE client transaction, sharing one arena lifetime.
pub const Dialog = struct {
    /// Routing and header state.
    call: Call,
    /// INVITE client transaction, if one is running.
    invite_txn: ?txn.Transaction,
    /// The forwarded CANCEL, resent until the callee answers it.
    cancel_txn: ?txn.Transaction = null,
    /// Owns the dialog's allocations; freed by removeCall.
    arena: *std.heap.ArenaAllocator,

    /// Copies a final error response into the arena and caches it on the
    /// transaction. No-op without a transaction.
    pub fn storeInviteResponse(self: *Dialog, response: []const u8) !void {
        if (self.invite_txn) |*t| {
            t.response_buf = try self.arena.allocator().dupe(u8, response);
        }
    }

    /// A 1xx stops Timer A/B and (re)starts the Timer C ring limit.
    pub fn provisionalInviteTxn(self: *Dialog, now_ms: i64) void {
        if (self.invite_txn) |*t| {
            if (t.state != .trying and t.state != .proceeding) return;
            t.state = .proceeding;
            t.provisional = true;
            t.next_fire_at_ms = now_ms + txn.timer_c_ms;
        }
    }

    /// Moves the transaction to completed and arms Timer D. No-op without one.
    pub fn completeInviteTxn(self: *Dialog, now_ms: i64) void {
        if (self.invite_txn) |*t| {
            t.state = .completed;
            t.next_fire_at_ms = now_ms + txn.timer_d_ms;
        }
    }
};

/// Concurrent dialog cap; bounds memory under INVITE floods.
pub const max_dialogs: usize = 512;

/// Returns the dialog for `call_id`, creating it from `default` if missing or
/// terminated. The map key is an owned copy; the pointer is invalidated by
/// later map insertions.
pub fn ensureDialog(
    calls: *std.StringHashMap(Dialog),
    allocator: std.mem.Allocator,
    call_id: []const u8,
    default: Call,
) !*Dialog {
    if (calls.getPtr(call_id)) |dlg| {
        if (dlg.call.state == .terminated) {
            removeCall(calls, allocator, call_id);
        } else {
            return dlg;
        }
    }

    const gop = try calls.getOrPut(call_id);
    if (gop.found_existing) return gop.value_ptr;

    errdefer _ = calls.remove(call_id);
    gop.key_ptr.* = try allocator.dupe(u8, call_id);
    errdefer allocator.free(gop.key_ptr.*);

    const arena = try allocator.create(std.heap.ArenaAllocator);
    errdefer allocator.destroy(arena);

    arena.* = std.heap.ArenaAllocator.init(allocator);
    gop.value_ptr.* = .{ .call = default, .invite_txn = null, .arena = arena };
    return gop.value_ptr;
}

/// Removes the dialog and frees its arena and key. No-op if absent.
pub fn removeCall(
    calls: *std.StringHashMap(Dialog),
    allocator: std.mem.Allocator,
    call_id: []const u8,
) void {
    if (calls.fetchRemove(call_id)) |kv| {
        kv.value.arena.deinit();
        allocator.destroy(kv.value.arena);
        allocator.free(kv.key);
    }
}

/// Returns milliseconds until the next retransmit or Timer B expiry across
/// dialogs, clamped to [0, Timer D].
pub fn nextDialogTimeout(dialogs: *std.StringHashMap(Dialog), now_ms: i64) i64 {
    var min_timeout: i64 = txn.timer_d_ms;
    var it = dialogs.iterator();
    while (it.next()) |entry| {
        if (entry.value_ptr.call.deadline()) |at| {
            if (at - now_ms < min_timeout) min_timeout = at - now_ms;
        }
        if (entry.value_ptr.cancel_txn) |*t| {
            if (t.state != .terminated) min_timeout = @min(min_timeout, t.next_fire_at_ms - now_ms);
        }
        if (entry.value_ptr.invite_txn) |*t| {
            if (t.state == .terminated) continue;
            const fire_in = t.next_fire_at_ms - now_ms;
            if (fire_in < min_timeout) min_timeout = fire_in;
            if (t.state == .trying) {
                const lapse_in = (t.created_at_ms + txn.timer_b_ms) - now_ms;
                if (lapse_in < min_timeout) min_timeout = lapse_in;
            }
        }
    }
    if (min_timeout < 0) min_timeout = 0;
    return min_timeout;
}

/// Reports whether two addresses have the same IP and port.
pub fn addressEqual(a: std.Io.net.IpAddress, b: std.Io.net.IpAddress) bool {
    return std.Io.net.IpAddress.eql(&a, &b);
}

test "addressEqual returns true for same address" {
    const a = std.Io.net.IpAddress{ .ip4 = std.Io.net.Ip4Address{ .bytes = .{ 192, 168, 1, 100 }, .port = 5060 } };
    const b = std.Io.net.IpAddress{ .ip4 = std.Io.net.Ip4Address{ .bytes = .{ 192, 168, 1, 100 }, .port = 5060 } };
    try testing.expect(addressEqual(a, b));
}

test "addressEqual returns false for different IP" {
    const a = std.Io.net.IpAddress{ .ip4 = std.Io.net.Ip4Address{ .bytes = .{ 192, 168, 1, 100 }, .port = 5060 } };
    const b = std.Io.net.IpAddress{ .ip4 = std.Io.net.Ip4Address{ .bytes = .{ 192, 168, 1, 101 }, .port = 5060 } };
    try testing.expect(!addressEqual(a, b));
}

test "addressEqual returns false for different port" {
    const a = std.Io.net.IpAddress{ .ip4 = std.Io.net.Ip4Address{ .bytes = .{ 192, 168, 1, 100 }, .port = 5060 } };
    const b = std.Io.net.IpAddress{ .ip4 = std.Io.net.Ip4Address{ .bytes = .{ 192, 168, 1, 100 }, .port = 5061 } };
    try testing.expect(!addressEqual(a, b));
}

test "Call default state is proceeding" {
    const caller_addr = std.Io.net.IpAddress{ .ip4 = std.Io.net.Ip4Address{ .bytes = .{ 192, 168, 1, 100 }, .port = 5060 } };

    const call = Call{ .caller_addr = caller_addr };
    try testing.expect(call.state == .proceeding);
    try testing.expect(call.callee_contact_addr == null);
    try testing.expect(call.callee_resp_addr == null);
    try testing.expect(call.invite_branch == null);
}

test "CallState has all expected states" {
    try testing.expect(@as(u16, @backingInt(CallState.proceeding)) == 0);
    try testing.expect(@as(u16, @backingInt(CallState.ringing)) == 1);
    try testing.expect(@as(u16, @backingInt(CallState.answered)) == 2);
    try testing.expect(@as(u16, @backingInt(CallState.established)) == 3);
    try testing.expect(@as(u16, @backingInt(CallState.canceling)) == 4);
    try testing.expect(@as(u16, @backingInt(CallState.terminated)) == 5);
}

test "ensureDialog creates a dialog on miss" {
    var alloc = std.heap.ArenaAllocator.init(testing.allocator);
    defer alloc.deinit();
    const allocator = alloc.allocator();

    var calls = std.StringHashMap(Dialog).init(allocator);
    defer calls.deinit();

    const caller_addr = std.Io.net.IpAddress{ .ip4 = std.Io.net.Ip4Address{ .bytes = .{ 192, 168, 1, 100 }, .port = 5060 } };

    const dlg = try ensureDialog(&calls, allocator, "call-id-123", Call{ .caller_addr = caller_addr });
    try testing.expect(calls.contains("call-id-123"));
    try std.testing.expect(dlg.call.caller_addr.ip4.port == 5060);
    try std.testing.expect(dlg.invite_txn == null);
}

test "ensureDialog returns the existing dialog on hit" {
    var alloc = std.heap.ArenaAllocator.init(testing.allocator);
    defer alloc.deinit();
    const allocator = alloc.allocator();

    var calls = std.StringHashMap(Dialog).init(allocator);
    defer calls.deinit();

    const caller_addr1 = std.Io.net.IpAddress{ .ip4 = std.Io.net.Ip4Address{ .bytes = .{ 192, 168, 1, 100 }, .port = 5060 } };

    const caller_addr2 = std.Io.net.IpAddress{ .ip4 = std.Io.net.Ip4Address{ .bytes = .{ 192, 168, 1, 200 }, .port = 5070 } };

    const dlg = try ensureDialog(&calls, allocator, "call-id-123", Call{ .caller_addr = caller_addr1 });
    dlg.call.state = .ringing;

    const again = try ensureDialog(&calls, allocator, "call-id-123", Call{ .caller_addr = caller_addr2 });
    try testing.expect(again == dlg);
    try testing.expect(again.call.state == .ringing);
    try testing.expect(again.call.caller_addr.ip4.port == 5060);
}

test "ensureDialog replaces stale terminated dialogs" {
    var alloc = std.heap.ArenaAllocator.init(testing.allocator);
    defer alloc.deinit();
    const allocator = alloc.allocator();

    var calls = std.StringHashMap(Dialog).init(allocator);
    defer calls.deinit();

    const caller_addr = std.Io.net.IpAddress{ .ip4 = std.Io.net.Ip4Address{ .bytes = .{ 192, 168, 1, 100 }, .port = 5060 } };

    const dlg = try ensureDialog(&calls, allocator, "call-id-123", Call{ .caller_addr = caller_addr });
    dlg.call.state = .terminated;

    const fresh = try ensureDialog(&calls, allocator, "call-id-123", Call{ .caller_addr = caller_addr });
    try std.testing.expect(fresh.call.state == .proceeding);
    try std.testing.expectEqual(@as(usize, 1), calls.count());
}

test "removeCall tears down the dialog arena" {
    var alloc = std.heap.ArenaAllocator.init(testing.allocator);
    defer alloc.deinit();
    const allocator = alloc.allocator();

    var calls = std.StringHashMap(Dialog).init(allocator);
    defer calls.deinit();

    const caller_addr = std.Io.net.IpAddress{ .ip4 = std.Io.net.Ip4Address{ .bytes = .{ 192, 168, 1, 100 }, .port = 5060 } };

    const dlg = try ensureDialog(&calls, allocator, "call-id-123", Call{ .caller_addr = caller_addr });
    dlg.call.invite_branch = try dlg.arena.allocator().dupe(u8, "z9hG4bKabc123");
    try testing.expect(calls.contains("call-id-123"));

    removeCall(&calls, allocator, "call-id-123");
    try testing.expect(!calls.contains("call-id-123"));
}

test "dialog invite transaction store and complete" {
    var alloc = std.heap.ArenaAllocator.init(testing.allocator);
    defer alloc.deinit();
    const allocator = alloc.allocator();

    var calls = std.StringHashMap(Dialog).init(allocator);
    defer calls.deinit();

    const caller_addr = std.Io.net.IpAddress{ .ip4 = std.Io.net.Ip4Address{ .bytes = .{ 192, 168, 1, 100 }, .port = 5060 } };
    const dlg = try ensureDialog(&calls, allocator, "call-id-123", Call{ .caller_addr = caller_addr });

    try dlg.storeInviteResponse("SIP/2.0 200 OK\r\n\r\n");
    dlg.completeInviteTxn(1000);
    try std.testing.expect(dlg.invite_txn == null);

    const t = try txn.makeTransaction(allocator, 1000, "z9hG4bKx", .INVITE, .invite, "INVITE x\r\n\r\n", caller_addr);
    dlg.invite_txn = t;
    try dlg.storeInviteResponse("SIP/2.0 486 Busy\r\n\r\n");
    try std.testing.expectEqualStrings("SIP/2.0 486 Busy\r\n\r\n", dlg.invite_txn.?.response_buf.?);
    dlg.completeInviteTxn(1000);
    try std.testing.expect(dlg.invite_txn.?.state == .completed);
    try std.testing.expectEqual(@as(i64, 1000 + txn.timer_d_ms), dlg.invite_txn.?.next_fire_at_ms);
}

test "nextDialogTimeout defaults and overdue" {
    var alloc = std.heap.ArenaAllocator.init(testing.allocator);
    defer alloc.deinit();
    const allocator = alloc.allocator();

    var calls = std.StringHashMap(Dialog).init(allocator);
    defer calls.deinit();

    try std.testing.expectEqual(@as(i64, txn.timer_d_ms), nextDialogTimeout(&calls, 1000));

    const caller_addr = std.Io.net.IpAddress{ .ip4 = std.Io.net.Ip4Address{ .bytes = .{ 192, 168, 1, 100 }, .port = 5060 } };
    const dlg = try ensureDialog(&calls, allocator, "call-id-123", Call{ .caller_addr = caller_addr });
    dlg.invite_txn = try txn.makeTransaction(allocator, 1000, "z9hG4bKx", .INVITE, .invite, "INVITE x\r\n\r\n", caller_addr);
    dlg.invite_txn.?.next_fire_at_ms = 0;
    try std.testing.expectEqual(@as(i64, 0), nextDialogTimeout(&calls, 5000));

    dlg.invite_txn.?.state = .terminated;
    try std.testing.expectEqual(@as(i64, txn.timer_d_ms), nextDialogTimeout(&calls, 5000));
}

test "ensureDialog keys by content, not pointer" {
    var alloc = std.heap.ArenaAllocator.init(testing.allocator);
    defer alloc.deinit();
    const allocator = alloc.allocator();

    var calls = std.StringHashMap(Dialog).init(allocator);
    defer calls.deinit();

    const caller_addr = std.Io.net.IpAddress{ .ip4 = std.Io.net.Ip4Address{ .bytes = .{ 192, 168, 1, 100 }, .port = 5060 } };

    _ = try ensureDialog(&calls, allocator, "call-id-123", Call{ .caller_addr = caller_addr });

    const different_ptr = "call-id-123";
    const again = try ensureDialog(&calls, allocator, different_ptr, Call{ .caller_addr = caller_addr });
    try std.testing.expectEqual(@as(usize, 1), calls.count());
    try testing.expect(again.call.caller_addr.ip4.port == 5060);
}
