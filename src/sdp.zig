//! Minimal SDP parsing and rewriting for media negotiation.
//! Handles only IPv4 connection lines and audio media lines.

const std = @import("std");

const log = std.log.scoped(.sdp);

/// Audio endpoint described by an SDP body.
pub const MediaInfo = struct {
    /// Connection address; borrows the parsed body.
    ip_addr: []const u8,
    port: u16,
    /// First payload format on the audio line.
    payload_type: u7,
};

/// Extracts the audio endpoint from `body`. Returns error.MalformedSdp if the
/// address or port is missing or the audio line is invalid.
pub fn parseSdp(body: []const u8) !MediaInfo {
    var ip_addr: []const u8 = "";
    var port: u16 = 0;
    var payload_type: u7 = 0;
    var lines = std.mem.splitScalar(u8, body, '\n');
    while (lines.next()) |raw_line| {
        const line = std.mem.trim(u8, raw_line, "\r");
        if (line.len < 2) continue;
        if (std.mem.startsWith(u8, line, "c=IN IP4 ")) {
            ip_addr = line[9..];
        } else if (std.mem.startsWith(u8, line, "m=audio ")) {
            var tokens = std.mem.splitScalar(u8, line[8..], ' ');
            const port_str = tokens.next() orelse return error.MalformedSdp;
            port = std.fmt.parseInt(u16, port_str, 10) catch return error.MalformedSdp;
            _ = tokens.next() orelse return error.MalformedSdp;
            const pt_str = tokens.next() orelse return error.MalformedSdp;
            const pt = std.fmt.parseInt(u8, pt_str, 10) catch return error.MalformedSdp;
            payload_type = @truncate(pt);
        }
    }
    if (ip_addr.len == 0 or port == 0) {
        return error.MalformedSdp;
    }
    return .{ .ip_addr = ip_addr, .port = port, .payload_type = payload_type };
}

/// Returns a copy of `body` with the connection IP and audio port replaced,
/// CRLF line endings and no empty lines. Caller owns the result.
pub fn rewriteSdp(
    body: []const u8,
    new_ip: []const u8,
    new_port: u16,
    allocator: std.mem.Allocator,
) ![]u8 {
    var result = std.ArrayList(u8).initCapacity(allocator, 128) catch return error.OutOfMemory;
    errdefer result.deinit(allocator);

    var lines = std.mem.splitScalar(u8, body, '\n');
    while (lines.next()) |raw_line| {
        const line = std.mem.trim(u8, raw_line, "\r");
        // Skips the empty piece after the final newline.
        if (line.len == 0) continue;
        if (line.len > 9 and std.mem.eql(u8, line[0..9], "c=IN IP4 ")) {
            try result.appendSlice(allocator, "c=IN IP4 ");
            try result.appendSlice(allocator, new_ip);
            try result.appendSlice(allocator, "\r\n");
        } else if (line.len > 8 and std.mem.eql(u8, line[0..8], "m=audio ")) {
            try result.appendSlice(allocator, "m=audio ");
            const port_str = try allocator.print("{d}", .{new_port});
            defer allocator.free(port_str);

            try result.appendSlice(allocator, port_str);
            try result.appendSlice(allocator, " RTP/AVP ");
            // Formats follow the third space; the port's width varies.
            var spaces: usize = 0;
            var rest: []const u8 = "";
            for (line, 0..) |c, i| {
                if (c == ' ') {
                    spaces += 1;
                    if (spaces == 3) {
                        rest = line[i + 1 ..];
                        break;
                    }
                }
            }

            try result.appendSlice(allocator, rest);
            try result.appendSlice(allocator, "\r\n");
        } else {
            try result.appendSlice(allocator, line);
            try result.appendSlice(allocator, "\r\n");
        }
    }
    return try result.toOwnedSlice(allocator);
}

test "parse SDP basic" {
    const sdp =
        "v=0\r\n" ++
        "o=alice 123456 789 IN IP4 192.168.1.5\r\n" ++
        "s=Session\r\n" ++
        "c=IN IP4 192.168.1.5\r\n" ++
        "m=audio 8000 RTP/AVP 0\r\n";

    const info = try parseSdp(sdp);
    try std.testing.expectEqualStrings("192.168.1.5", info.ip_addr);
    try std.testing.expectEqual(@as(u16, 8000), info.port);
    try std.testing.expectEqual(@as(u7, 0), info.payload_type);
}

test "rewrite SDP substitutes IP and port" {
    const sdp =
        "v=0\r\n" ++
        "o=alice 123456 789 IN IP4 192.168.1.5\r\n" ++
        "s=Session\r\n" ++
        "c=IN IP4 192.168.1.5\r\n" ++
        "m=audio 8000 RTP/AVP 0\r\n";

    const out = try rewriteSdp(sdp, "127.0.0.1", 10000, std.testing.allocator);
    defer std.testing.allocator.free(out);

    try std.testing.expectEqualStrings(
        "v=0\r\n" ++
            "o=alice 123456 789 IN IP4 192.168.1.5\r\n" ++
            "s=Session\r\n" ++
            "c=IN IP4 127.0.0.1\r\n" ++
            "m=audio 10000 RTP/AVP 0\r\n",
        out,
    );
}
