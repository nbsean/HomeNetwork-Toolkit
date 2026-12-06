# SPDX-License-Identifier: GPL-3.0-or-later
# homenet-web build-time strip of the staged www/ *.js and *.css (POSIX awk;
# the www/ sources in git are never rewritten). Shared by build-ipk.sh and
# the SDK/feed Makefile; a build tool only, never installed.
#   awk -v mode=js|css -v rel=<www path> -f strip-www.awk <src> > <dst>
# Removes only what is certainly a comment or blank, keeping every remaining
# line (and its line break, so no ASI change):
#   - line 1 is kept verbatim (SPDX header);
#   - a comment block whose /* starts a line (after blanks) up to the line
#     ending in */ (an opener with */ elsewhere on its line fails);
#   - js: whole-line // comments;
#   - leading / trailing blanks and empty lines.
# Code lines are kept as they are (inline comments included). Guards fail
# the build (exit 2) on input the line rules could corrupt: a backtick or a
# trailing backslash in a code line, a carriage return, a code line whose
# last /* is not closed later on the same line, an unterminated block.
# v2.1.1 (js only): each code line is then compacted token by token. String
# and regex literals are copied verbatim, inline /* */ and trailing //
# comments are dropped, and a blank run between two tokens is kept (as one
# space) only where joining them would change the tokens: word + word, + +,
# - -, / / or / *, < !, - >, digit + dot. Line breaks are never touched, so
# automatic semicolon insertion and error line numbers stay as in the source.
# A regex literal that does not close on its line fails the build.
function fail(msg) {
	printf "[build-ipk] ERROR: strip-www guard (%s) %s:%d: %s\n", mode, rel, FNR, msg | "cat 1>&2"
	bad = 1
	exit 2
}
# isword: identifier / number character; any non-ASCII byte or character
# counts as one (byte-wise awks and UTF-8 awks agree on this).
function isword(ch) { return ch ~ /[A-Za-z0-9_$]/ || ch !~ /[\t -~]/ }
# need_space: would joining a and b (last / first char) change the tokens?
function need_space(a, b) {
	if (isword(a) && isword(b)) return 1
	if ((a == "+" || a == "-") && a == b) return 1
	if (a == "/" && (b == "/" || b == "*")) return 1
	if (a == "<" && b == "!") return 1
	if (a == "-" && b == ">") return 1
	if (a ~ /[0-9]/ && b == ".") return 1
	return 0
}
# compact one js code line (see the header). prev: last token kind for the
# regex / division decision ("" at line start, "w" word, "k" keyword that
# may precede a regex, "c" closing ) ] }, "p" other punctuation, "s" literal).
function compact(t,    out, i, n, c, j, d, cls, w, pend, prev) {
	out = ""; i = 1; n = length(t); pend = 0; prev = ""
	while (i <= n) {
		c = substr(t, i, 1)
		if (c == " " || c == "\t") { pend = 1; i++; continue }
		if (c == "/" && substr(t, i + 1, 1) == "/") break
		if (c == "/" && substr(t, i + 1, 1) == "*") {
			j = index(substr(t, i + 2), "*/")
			i = i + 2 + j + 1; pend = 1; continue
		}
		if (c == "'" || c == "\"") {
			j = i + 1
			while (j <= n && substr(t, j, 1) != c) j += (substr(t, j, 1) == "\\") ? 2 : 1
			if (j > n) fail("string literal not closed on its line")
			w = substr(t, i, j - i + 1); i = j + 1; d = "s"
		} else if (c == "/" && (prev == "" || prev == "k" || prev == "p")) {
			j = i + 1; cls = 0
			while (j <= n) {
				d = substr(t, j, 1)
				if (d == "\\") { j += 2; continue }
				if (d == "[") cls = 1
				else if (d == "]") cls = 0
				else if (d == "/" && !cls) break
				j++
			}
			if (j > n) fail("regex literal not closed on its line")
			j++
			while (j <= n && substr(t, j, 1) ~ /[a-z]/) j++
			w = substr(t, i, j - i); i = j; d = "s"
		} else if (isword(c)) {
			j = i
			while (j <= n && isword(substr(t, j, 1))) j++
			w = substr(t, i, j - i); i = j
			d = (w ~ /^(return|typeof|instanceof|in|of|new|delete|void|throw|case|do|else|yield|await)$/) ? "k" : "w"
		} else {
			w = c; i++
			d = (c == ")" || c == "]" || c == "}") ? "c" : "p"
		}
		if (pend && out != "" && need_space(substr(out, length(out), 1), substr(w, 1, 1))) out = out " "
		out = out w; pend = 0; prev = d
	}
	return out
}
{
	line = $0
	if (index(line, "\r")) fail("carriage return")
	if (FNR == 1) { print line; next }
	t = line
	sub(/^[ \t]+/, "", t)
	sub(/[ \t]+$/, "", t)
	if (inblk) {
		c = index(t, "*/")
		if (c) {
			if (c != length(t) - 1) fail("*/ not at end of line inside a comment block")
			inblk = 0
		}
		next
	}
	if (t == "") next
	if (mode == "js" && substr(t, 1, 2) == "//") next
	if (substr(t, 1, 2) == "/*") {
		rest = substr(t, 3)
		c = index(rest, "*/")
		if (c == 0) { inblk = 1; next }
		if (c != length(rest) - 1) fail("comment shares a line with code")
		next
	}
	if (mode == "js" && index(t, "`")) fail("backtick in a code line (template literal)")
	if (t ~ /\\$/) fail("trailing backslash (line continuation)")
	# a /* opened on a code line must close on the same line
	s = t
	while ((o = index(s, "/*")) > 0) {
		s = substr(s, o + 2)
		c = index(s, "*/")
		if (c == 0) fail("/* on a code line is not closed on that line")
		s = substr(s, c + 2)
	}
	if (mode == "js") {
		t = compact(t)
		if (t == "") next
	}
	print t
}
END {
	if (bad) exit 2
	if (inblk) fail("unterminated /* comment")
}
