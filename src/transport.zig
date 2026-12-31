//! Thin wrapper around the std UDP socket for SIP/RTP I/O.

const std = @import("std");
const Io = std.Io;
const net = std.Io.net;

const log = std.log.scoped(.transport);

/// Buffer size for SIP messages: no UDP datagram is larger, so none is cut off.
pub const max_datagram = 65535;

/// Errors returned by UDP socket operations.
pub const TransportError = error{
    SocketBindFailed,
    SendFailed,
    PacketTooLarge,
};

/// Zero-duration timeout: turns a receive into a non-blocking poll.
pub fn pollTimeout() Io.Timeout {
    return .{ .duration = .{ .raw = .zero, .clock = .real } };
}

/// Timeout `ms` milliseconds from now.
pub fn timeoutMs(ms: i64) Io.Timeout {
    return .{ .duration = .{ .raw = Io.Duration.fromMilliseconds(ms), .clock = .real } };
}

/// A bound UDP socket with receive/send helpers.
pub const UdpSocket = struct {
    /// Underlying bound socket.
    socket: net.Socket,
    /// I/O implementation used for all socket calls.
    io: Io,

    /// Binds IPv4 UDP on all interfaces; port 0 picks a free port.
    /// Fails with SocketBindFailed.
    pub fn init(io: Io, port: u16) !UdpSocket {
        return initOn(io, @splat(0), port);
    }

    /// Like `init`, but bound to one local address.
    pub fn initOn(io: Io, ip: [4]u8, port: u16) !UdpSocket {
        const addr = net.IpAddress{ .ip4 = .{ .bytes = ip, .port = port } };
        const socket = addr.bind(io, .{
            .mode = .dgram,
            .protocol = .udp,
        }) catch return error.SocketBindFailed;
        return .{ .socket = socket, .io = io };
    }

    /// Closes the socket.
    pub fn deinit(self: *UdpSocket) void {
        self.socket.close(self.io);
    }

    /// Blocks for one datagram; `data` borrows `buf`.
    pub fn recvFrom(self: *UdpSocket, buf: []u8) !struct { data: []u8, from: net.IpAddress } {
        const message = self.socket.receive(self.io, buf) catch |err| {
            return err;
        };
        return .{ .data = message.data, .from = message.from };
    }

    /// Like recvFrom, but fails with error.Timeout once `timeout` elapses.
    pub fn recvFromTimeout(self: *UdpSocket, buf: []u8, timeout: Io.Timeout) !struct { data: []u8, from: net.IpAddress } {
        const message = try self.socket.receiveTimeout(self.io, buf, timeout);
        return .{ .data = message.data, .from = message.from };
    }

    /// Sends one datagram. Fails with PacketTooLarge or SendFailed.
    pub fn sendTo(self: *UdpSocket, buf: []const u8, to: net.IpAddress) !void {
        self.socket.send(self.io, &to, buf) catch |err| switch (err) {
            error.MessageOversize => return error.PacketTooLarge,
            else => return error.SendFailed,
        };
    }

    /// Sends to the IPv4 address of `ip` at `port`.
    pub fn sendToPort(self: *UdpSocket, buf: []const u8, ip: net.IpAddress, port: u16) !void {
        const addr = net.IpAddress{ .ip4 = net.Ip4Address{ .bytes = ip.ip4.bytes, .port = port } };
        try self.sendTo(buf, addr);
    }
};

test "UdpSocket init and deinit" {
    const io = std.testing.io;
    var socket = try UdpSocket.init(io, 0);
    defer socket.deinit();
}

test "UdpSocket send and receive loopback" {
    const io = std.testing.io;

    var sender = try UdpSocket.init(io, 0);
    defer sender.deinit();

    var receiver = try UdpSocket.init(io, 0);
    defer receiver.deinit();

    const receiver_addr = net.IpAddress{ .ip4 = net.Ip4Address.loopback(receiver.socket.address.ip4.port) };
    const test_data = "Hello UDP";
    try sender.sendTo(test_data, receiver_addr);

    var buf: [1024]u8 = undefined;
    const result = try receiver.recvFrom(&buf);

    try std.testing.expectEqualStrings(test_data, result.data);
}

test "recvFromTimeout with zero duration polls without blocking" {
    const io = std.testing.io;

    var socket = try UdpSocket.init(io, 0);
    defer socket.deinit();

    var buf: [1024]u8 = undefined;
    const result = socket.recvFromTimeout(&buf, pollTimeout());
    try std.testing.expectError(error.Timeout, result);
}

test "recvFromTimeout receives loopback datagram" {
    const io = std.testing.io;

    var sender = try UdpSocket.init(io, 0);
    defer sender.deinit();

    var receiver = try UdpSocket.init(io, 0);
    defer receiver.deinit();

    const receiver_addr = net.IpAddress{ .ip4 = net.Ip4Address.loopback(receiver.socket.address.ip4.port) };
    const test_data = "Hello timeout";
    try sender.sendTo(test_data, receiver_addr);

    var buf: [1024]u8 = undefined;
    const result = try receiver.recvFromTimeout(&buf, timeoutMs(2000));

    try std.testing.expectEqualStrings(test_data, result.data);
}
