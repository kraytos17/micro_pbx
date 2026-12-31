//! Test-only allocator wrapper counting alloc/free calls and allocated bytes.
//! Use page_allocator as parent when measuring; SafeAllocator inflates numbers.

const std = @import("std");

/// Allocator that forwards to `parent` and keeps counters.
pub const Counting = struct {
    /// Allocator that does the actual work.
    parent: std.mem.Allocator,
    /// Number of alloc calls.
    allocs: usize = 0,
    /// Number of free calls.
    frees: usize = 0,
    /// Total bytes requested, including remap growth; never decreases.
    bytes_allocated: usize = 0,

    const vtable: std.mem.Allocator.VTable = .{
        .alloc = allocFn,
        .resize = resizeFn,
        .remap = remapFn,
        .free = freeFn,
    };

    /// Returns the counting allocator; `self` must outlive it.
    pub fn allocator(self: *Counting) std.mem.Allocator {
        return .{ .ptr = self, .vtable = &vtable };
    }

    /// Returns allocations not yet freed.
    pub fn outstanding(self: *const Counting) usize {
        return self.allocs - self.frees;
    }

    /// Counts and forwards an allocation.
    fn allocFn(ptr: *anyopaque, len: usize, alignment: std.mem.Alignment, ret_addr: usize) ?[*]u8 {
        const self: *Counting = @ptrCast(@alignCast(ptr));
        self.allocs += 1;
        self.bytes_allocated += len;
        return std.mem.Allocator.rawAlloc(self.parent, len, alignment, ret_addr);
    }

    /// Forwards a remap, counting requested growth.
    fn remapFn(ptr: *anyopaque, memory: []u8, alignment: std.mem.Alignment, new_len: usize, ret_addr: usize) ?[*]u8 {
        const self: *Counting = @ptrCast(@alignCast(ptr));
        self.bytes_allocated += new_len -| memory.len;
        return std.mem.Allocator.rawRemap(self.parent, memory, alignment, new_len, ret_addr);
    }

    /// Counts and forwards a free.
    fn freeFn(ptr: *anyopaque, memory: []u8, alignment: std.mem.Alignment, ret_addr: usize) void {
        const self: *Counting = @ptrCast(@alignCast(ptr));
        self.frees += 1;
        return std.mem.Allocator.rawFree(self.parent, memory, alignment, ret_addr);
    }

    /// Forwards a resize without counting.
    fn resizeFn(ptr: *anyopaque, memory: []u8, alignment: std.mem.Alignment, new_len: usize, ret_addr: usize) bool {
        const self: *Counting = @ptrCast(@alignCast(ptr));
        return std.mem.Allocator.rawResize(self.parent, memory, alignment, new_len, ret_addr);
    }
};

test "counting allocator passes through" {
    var counting = Counting{ .parent = std.heap.page_allocator };
    const alloc = counting.allocator();
    const mem = try alloc.alloc(u8, 64);
    try std.testing.expectEqual(@as(usize, 1), counting.allocs);
    alloc.free(mem);
    try std.testing.expectEqual(@as(usize, 1), counting.frees);
    try std.testing.expectEqual(@as(usize, 0), counting.outstanding());
}
