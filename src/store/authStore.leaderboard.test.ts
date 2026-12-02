import { beforeEach, describe, expect, it, vi } from "vitest";

const { limit, rpc, select } = vi.hoisted(() => ({
  limit: vi.fn(),
  rpc: vi.fn(),
  select: vi.fn(),
}));
vi.mock("../lib/supabase", () => ({
  isSupabaseConfigured: () => true,
  supabase: {
    from: () => ({
      select: (cols: string) => {
        select(cols);
        return { order: () => ({ limit }) };
      },
    }),
    rpc,
  },
}));
import { useAuthStore } from "./authStore";

describe("fetchLeaderboard", () => {
  beforeEach(() => {
    limit.mockReset();
    rpc.mockReset();
    select.mockReset();
    limit.mockResolvedValue({
      data: [
        { display_name: "A", avatar_url: null, xp: 20, level: 2 },
        { display_name: "B", avatar_url: null, xp: 10, level: 1 },
      ],
      error: null,
    });
  });

  it("never selects the id column from the public view", async () => {
    useAuthStore.setState({ user: null });
    await useAuthStore.getState().fetchLeaderboard();
    expect(select).toHaveBeenCalledWith("display_name, avatar_url, xp, level");
    expect(useAuthStore.getState().leaderboard.map((e) => e.rank)).toEqual([
      1, 2,
    ]);
    expect(rpc).not.toHaveBeenCalled();
  });

  it("gets a signed-in user's rank from my_leaderboard_rank", async () => {
    useAuthStore.setState({ user: { id: "fixture" } as never });
    rpc.mockResolvedValue({ data: 7, error: null });
    await useAuthStore.getState().fetchLeaderboard();
    expect(rpc).toHaveBeenCalledWith("my_leaderboard_rank");
    expect(useAuthStore.getState().userRank).toBe(7);
  });

  it("keeps the list when the rank call fails", async () => {
    useAuthStore.setState({ user: { id: "fixture" } as never });
    rpc.mockResolvedValue({ data: null, error: { message: "boom" } });
    await useAuthStore.getState().fetchLeaderboard();
    expect(useAuthStore.getState().leaderboard).toHaveLength(2);
    expect(useAuthStore.getState().userRank).toBeNull();
  });
});
