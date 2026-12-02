package com.example;

import com.example.extra.Util;

public class Hello {
    static int counter = 7;
    private String name;

    public Hello(String name) { this.name = name; }

    public static int add(int a, int b) { return a + b; }

    public int sum(int n) {
        int total = 0;
        for (int i = 0; i < n; i++) {
            if (i % 2 == 0) total += i; else total -= 1;
        }
        return total;
    }

    public String greet() { return "Hello, " + name; }

    static String kind(int k) {
        switch (k) {
            case 1: return "one";
            case 2: return "two";
            case 3: return "three";
            default: return "many";
        }
    }

    static int parse(String s) {
        try {
            return Integer.parseInt(s);
        } catch (NumberFormatException e) {
            return -1;
        }
    }

    public static void main(String[] args) {
        Hello h = new Hello("world");
        System.out.println(h.greet());
        counter = add(counter, h.sum(10));
        System.out.println(kind(args.length) + parse("42") + Util.twice(counter) + Util.tag());
    }
}
