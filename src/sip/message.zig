//! SIP message model: method, request/response headers, and the parsed message union.

const std = @import("std");

const log = std.log.scoped(.message);

/// SIP request methods supported by the PBX.
pub const Method = enum {
    REGISTER,
    INVITE,
    ACK,
    BYE,
    CANCEL,
    OPTIONS,
    MESSAGE,
    UPDATE,

    /// Parses a case-sensitive method name; error.UnknownMethod otherwise.
    pub fn fromSlice(s: []const u8) !Method {
        if (std.mem.eql(u8, s, "REGISTER")) return .REGISTER;
        if (std.mem.eql(u8, s, "INVITE")) return .INVITE;
        if (std.mem.eql(u8, s, "ACK")) return .ACK;
        if (std.mem.eql(u8, s, "BYE")) return .BYE;
        if (std.mem.eql(u8, s, "CANCEL")) return .CANCEL;
        if (std.mem.eql(u8, s, "OPTIONS")) return .OPTIONS;
        if (std.mem.eql(u8, s, "MESSAGE")) return .MESSAGE;
        if (std.mem.eql(u8, s, "UPDATE")) return .UPDATE;
        return error.UnknownMethod;
    }

    /// Returns the method name as a static string.
    pub fn toSlice(self: Method) []const u8 {
        return @tagName(self);
    }
};

/// Broad status-class bucket derived from a response code.
pub const ResponseClass = enum {
    provisional,
    success,
    redirect,
    client_error,
    server_error,
    global_error,

    /// Classifies a status code; anything outside 1xx-5xx is global_error.
    pub fn of(code: u16) ResponseClass {
        return switch (code / 100) {
            1 => .provisional,
            2 => .success,
            3 => .redirect,
            4 => .client_error,
            5 => .server_error,
            else => .global_error,
        };
    }
};

/// A parsed SIP request. All slices borrow the parsed buffer.
pub const Request = struct {
    method: Method,
    request_uri: []const u8,
    /// Value of the first Via header line.
    via: []const u8,
    /// Branch parameter of the top Via, or "".
    via_branch: []const u8,
    /// Branch of the second Via, or "".
    via_branch2: []const u8,
    /// Full From header value.
    from: []const u8,
    /// From tag, or "".
    from_tag: []const u8,
    /// Full To header value.
    to: []const u8,
    to_tag: ?[]const u8,
    call_id: []const u8,
    cseq_num: u32,
    cseq_method: Method,
    /// Full Contact header value.
    contact: ?[]const u8,
    /// Expires header in seconds; null if absent or unparsable.
    expires: ?u32,
    content_type: ?[]const u8,
    /// Null if absent or unparsable.
    max_forwards: ?u32,
    /// Raw Authorization header value.
    authorization: ?[]const u8,
    /// Full Session-Expires header value (RFC 4028).
    session_expires: ?[]const u8 = null,
    /// Min-SE in seconds; null if absent or unparsable.
    min_se: ?u32 = null,
    /// `Supported` lists `timer`.
    timer_supported: bool = false,
    /// `Require` lists `timer`.
    timer_required: bool = false,
    /// Everything after the header section, possibly empty.
    body: []const u8,
};

/// A parsed SIP response. All slices borrow the parsed buffer.
pub const Response = struct {
    status_code: u16,
    /// May be empty.
    reason_phrase: []const u8,
    /// Value of the first Via header line.
    via: []const u8,
    /// Branch parameter of the top Via, or "".
    via_branch: []const u8,
    /// Branch of the second Via, or ""; the caller's when the top Via is ours.
    via_branch2: []const u8,
    /// Full From header value.
    from: []const u8,
    /// From tag, or "".
    from_tag: []const u8,
    /// Full To header value.
    to: []const u8,
    to_tag: ?[]const u8,
    call_id: []const u8,
    cseq_num: u32,
    cseq_method: Method,
    /// Full Contact header value.
    contact: ?[]const u8,
    /// Full Session-Expires header value (RFC 4028).
    session_expires: ?[]const u8 = null,
    /// Everything after the header section, possibly empty.
    body: []const u8,
};

/// A parsed SIP message: either a request or a response.
pub const Message = union(enum) {
    request: Request,
    response: Response,
};

test "ResponseClass.of buckets every status code" {
    try std.testing.expectEqual(ResponseClass.provisional, ResponseClass.of(100));
    try std.testing.expectEqual(ResponseClass.provisional, ResponseClass.of(180));
    try std.testing.expectEqual(ResponseClass.success, ResponseClass.of(200));
    try std.testing.expectEqual(ResponseClass.redirect, ResponseClass.of(302));
    try std.testing.expectEqual(ResponseClass.client_error, ResponseClass.of(404));
    try std.testing.expectEqual(ResponseClass.client_error, ResponseClass.of(487));
    try std.testing.expectEqual(ResponseClass.server_error, ResponseClass.of(500));
    try std.testing.expectEqual(ResponseClass.global_error, ResponseClass.of(600));
}
