package io.github.taiwoteni.policyengine.policy;

/**
 * Matches action and resource patterns where {@code *} stands for any run of characters, including none.
 * A plain loop rather than a regular expression, so a hostile pattern cannot cause catastrophic backtracking:
 * the worst case is proportional to the pattern length times the text length.
 */
public final class Glob {

    private Glob() {}

    public static boolean matches(String pattern, String text) {
        int p = 0;
        int t = 0;
        int star = -1;
        int resume = 0;
        while (t < text.length()) {
            if (p < pattern.length() && pattern.charAt(p) == '*') {
                star = p++;
                resume = t;
            } else if (p < pattern.length() && pattern.charAt(p) == text.charAt(t)) {
                p++;
                t++;
            } else if (star >= 0) {
                p = star + 1;
                t = ++resume;
            } else {
                return false;
            }
        }
        while (p < pattern.length() && pattern.charAt(p) == '*') {
            p++;
        }
        return p == pattern.length();
    }
}
