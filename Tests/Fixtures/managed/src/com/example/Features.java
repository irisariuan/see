package com.example;

import java.util.ArrayList;
import java.util.List;
import java.util.function.Function;
import java.util.function.Supplier;

/** Fixture for generics, inner classes, lambdas, string concatenation and enum/string switches. */
public class Features {
    enum Color { RED, GREEN, BLUE }

    static class Box<T> {
        T value;
        Box(T value) { this.value = value; }
        T get() { return value; }
    }

    static <T extends Comparable<T>> T max(List<T> items) {
        T best = null;
        for (T item : items) {
            if (best == null || item.compareTo(best) > 0) best = item;
        }
        return best;
    }

    static List<String> names(int n) {
        List<String> out = new ArrayList<>();
        for (int i = 0; i < n; i++) out.add("item" + i + "!");
        return out;
    }

    static Function<String, Integer> lengths() {
        return s -> s.length();
    }

    static Supplier<Box<String>> boxes(String v) {
        return () -> new Box<>(v);
    }

    static Function<String, Integer> parser() {
        return Integer::parseInt;
    }

    static String colorName(Color c) {
        switch (c) {
            case RED: return "red";
            case GREEN: return "green";
            default: return "other";
        }
    }

    static int depth(Shade s) {
        switch (s) {
            case DARK: return 2;
            case DIM: return 1;
            default: return 0;
        }
    }

    static int code(String s) {
        switch (s) {
            case "alpha": return 1;
            case "beta": return 2;
            default: return 0;
        }
    }
}
