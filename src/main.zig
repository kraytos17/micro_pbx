//! PBX entry point: bootstrap and logging configuration.

const std = @import("std");

const pbx = @import("pbx.zig");

const log = std.log.scoped(.main);

/// Compile-time logging configuration for the whole PBX.
pub const std_options: std.Options = .{
    .log_level = .debug,
    .logFn = pbxLog,
};

/// Writes a colored log line to stderr, prefixed with a UTC `HH:MM:SS.mmm` time.
fn pbxLog(
    comptime level: std.log.Level,
    comptime scope: @EnumLiteral(),
    comptime format: []const u8,
    args: anytype,
) void {
    const io = std.Options.debug_io;
    const ts = std.Io.Timestamp.now(io, std.Io.Clock.real);
    const secs = ts.toSeconds();
    const ms: u64 = @intCast(@mod(ts.toMilliseconds(), 1000));
    const epoch_seconds = std.time.epoch.EpochSeconds{ .secs = @intCast(@max(secs, 0)) };
    const day_seconds = epoch_seconds.getDaySeconds();
    var buffer: [64]u8 = undefined;
    const stderr = std.debug.lockStderr(&buffer).terminal();
    defer std.debug.unlockStderr();
    stderr.setColor(switch (level) {
        .err => .red,
        .warn => .yellow,
        .info => .green,
        .debug => .magenta,
    }) catch {};

    stderr.setColor(.bold) catch {};
    stderr.writer.print("[{d:0>2}:{d:0>2}:{d:0>2}.{d:0>3}] {s}", .{
        day_seconds.getHoursIntoDay(),
        day_seconds.getMinutesIntoHour(),
        day_seconds.getSecondsIntoMinute(),
        ms,
        level.asText(),
    }) catch return;

    stderr.setColor(.reset) catch {};
    stderr.setColor(.dim) catch {};
    stderr.setColor(.bold) catch {};
    if (scope != .default) stderr.writer.print("({t})", .{scope}) catch return;

    stderr.writer.print(": ", .{}) catch return;
    stderr.setColor(.reset) catch {};
    stderr.writer.print(format ++ "\n", args) catch return;
}

const usage = "usage: micro_pbx [--bind IP] [--port N] [--advertise IP] [--state FILE] [users.conf]";

const Options = struct {
    config: pbx.Config = .{},
    users_path: []const u8 = "users.conf",
    /// Registrations file; null keeps them in memory only.
    state_path: ?[]const u8 = null,
};

/// Parses the arguments after the program name. `args.next()` yields them.
fn parseArgs(args: anytype) !Options {
    var options: Options = .{};
    while (args.next()) |arg| {
        if (std.mem.eql(u8, arg, "--bind")) {
            options.config.bind = try parseIp(args.next() orelse return error.MissingValue);
        } else if (std.mem.eql(u8, arg, "--advertise")) {
            const ip = try parseIp(args.next() orelse return error.MissingValue);
            if (std.mem.allEqual(u8, &ip, 0)) return error.UnroutableAdvertise;
            options.config.advertise = ip;
        } else if (std.mem.eql(u8, arg, "--port")) {
            options.config.port = try std.fmt.parseInt(u16, args.next() orelse return error.MissingValue, 10);
            if (options.config.port == 0) return error.InvalidPort;
        } else if (std.mem.eql(u8, arg, "--state")) {
            options.state_path = args.next() orelse return error.MissingValue;
        } else if (std.mem.startsWith(u8, arg, "--")) {
            return error.UnknownOption;
        } else {
            options.users_path = arg;
        }
    }
    return options;
}

fn parseIp(text: []const u8) ![4]u8 {
    return (try std.Io.net.Ip4Address.parse(text, 0)).bytes;
}

/// Parses the command line, loads the users file and runs until error.
pub fn main(init: std.process.Init) !void {
    var gpa: std.heap.SafeAllocator = .init(std.heap.page_allocator, .{});
    defer _ = gpa.deinit();

    var arg_it = std.process.Args.Iterator.init(init.minimal.args);
    _ = arg_it.skip();
    const options = parseArgs(&arg_it) catch |err| {
        log.err("{t}; {s}", .{ err, usage });
        std.process.exit(2);
    };

    const config = options.config;
    // Every call with media holds two relay sockets.
    std.process.raiseFileDescriptorLimit();
    var server = try pbx.Pbx.init(gpa.allocator(), init.io, config);
    defer server.deinit();
    if (server.auth.loadUsersFile(options.users_path)) |loaded| {
        log.info("loaded {d} users from {s}", .{ loaded, options.users_path });
    } else |err| {
        log.warn("users file {s} unreadable ({}), nobody can register or call", .{ options.users_path, err });
    }
    if (options.state_path) |path| server.restoreRegistrations(path);

    const bind = config.bind;
    const ip = config.advertisedAddress();
    if (config.advertise == null and std.mem.allEqual(u8, &bind, 0)) {
        log.warn("no --advertise address, only clients on this machine will work", .{});
    }
    log.info("PBX listening on {d}.{d}.{d}.{d}:{d}, advertising {d}.{d}.{d}.{d}", .{
        bind[0], bind[1], bind[2], bind[3], config.port, ip[0], ip[1], ip[2], ip[3],
    });
    try server.run();
}

test {
    std.testing.refAllDecls(@This());
}

test "parseArgs reads options and the users path" {
    var args = std.mem.tokenizeScalar(u8, "--bind 10.0.0.5 --port 5080 --state regs my.conf", ' ');
    const options = try parseArgs(&args);
    try std.testing.expectEqual(5080, options.config.port);
    try std.testing.expectEqualStrings("my.conf", options.users_path);
    try std.testing.expectEqualStrings("regs", options.state_path.?);
    try std.testing.expectEqual([4]u8{ 10, 0, 0, 5 }, options.config.advertisedAddress());
}

test "parseArgs rejects bad input" {
    const cases = [_]struct { []const u8, anyerror }{
        .{ "--advertise 0.0.0.0", error.UnroutableAdvertise },
        .{ "--port 0", error.InvalidPort },
        .{ "--port", error.MissingValue },
        .{ "--verbose", error.UnknownOption },
    };
    for (cases) |case| {
        var args = std.mem.tokenizeScalar(u8, case[0], ' ');
        try std.testing.expectError(case[1], parseArgs(&args));
    }
}
