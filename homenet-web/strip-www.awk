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
function fail(msg) {
	printf "[build-ipk] ERROR: strip-www guard (%s) %s:%d: %s\n", mode, rel, FNR, msg | "cat 1>&2"
	bad = 1
	exit 2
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
	print t
}
END {
	if (bad) exit 2
	if (inblk) fail("unterminated /* comment")
}
