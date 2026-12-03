package com.example;

/** Control-flow shapes for the structuring tests (ManagedStructuringTests). */
public class Flow {
    static int loops(int n) {
        int total = 0;
        for (int i = 0; i < n; i++) {
            if (i == 3) continue;
            if (i > 10) break;
            total += i;
        }
        int j = n;
        while (j > 0) {
            j -= 2;
        }
        do {
            total--;
        } while (total > 100);
        return total + j;
    }

    static String nested(int a, int b) {
        if (a > 0) {
            if (b > 0) {
                return "both";
            }
            return "a";
        } else if (b > 0) {
            return "b";
        }
        return "none";
    }

    static int sw(int k) {
        int r;
        switch (k) {
            case 1: r = 10; break;
            case 2: case 3: r = 20; break;
            case 100: r = 30;
            case 200: r = 40; break;
            default: r = -1;
        }
        return r;
    }

    static int guarded(String s) {
        int v;
        try {
            v = Integer.parseInt(s);
        } catch (NumberFormatException e) {
            v = -1;
        } catch (RuntimeException e) {
            v = -2;
        } finally {
            System.out.println("done");
        }
        return v;
    }

    static int cond(int a, int b) {
        if (a > 0 && b < 5 || a == -1) {
            return 1;
        }
        return 0;
    }

    static int search(int[][] grid, int x) {
        int found = -1;
        outer:
        for (int r = 0; r < grid.length; r++) {
            for (int c = 0; c < grid[r].length; c++) {
                if (grid[r][c] == x) {
                    found = r;
                    break outer;
                }
            }
        }
        return found;
    }
}
