# luci-app-homenet build-time conservative strip of the staged www/ *.js and
# *.css (POSIX awk, no other dependency; the htdocs/ sources in git are never
# rewritten). Shared by build-ipk.sh and the SDK/feed Makefile; a build-time
# tool only, never installed into the IPK.
#   awk -v mode=js|css -v rel=<www path> -f strip.awk <src> > <dst>
#   js : drop whole-line // comments, leading/trailing blanks and empty lines;
#        every other line keeps its own line break (no ASI change), inline
#        // and /* */ comments are kept.
#   css: drop /* */ comments that occupy whole lines, except the attribution
#        block that opens on line 1 (kept verbatim); drop leading/trailing
#        blanks and empty lines; no token rewriting, no rule merging.
# Guards fail the build (exit 2, never skip) on input the line rules could
# corrupt: a backtick (template literal) outside a // comment line, a
# trailing backslash (line continuation), a carriage return, a /* or */ that
# does not open/close a comment occupying whole lines (comment/string
# interleaving), a nested /* or an unterminated comment.
function fail(msg) {
	printf "[build-ipk] ERROR: strip guard (%s) %s:%d: %s\n", mode, rel, FNR, msg | "cat 1>&2"
	bad = 1
	exit 2
}
function opener(s,    rest, c) {
	rest = substr(s, 3)
	if (index(rest, "/*")) fail("nested /*")
	c = index(rest, "*/")
	if (c == 0) return 1
	if (c != length(rest) - 1) fail("*/ not at end of line (comment shares a line with code)")
	return 0
}
{
	line = $0
	if (index(line, "\r")) fail("carriage return")
	t = line
	sub(/^[ \t]+/, "", t)
	sub(/[ \t]+$/, "", t)
	if (inblk) {
		if (index(t, "/*")) fail("nested /*")
		c = index(t, "*/")
		if (c) {
			if (c != length(t) - 1) fail("*/ not at end of line (comment shares a line with code)")
			inblk = 0
		}
		if (hdr) print line
		else if (mode == "js" && t != "") print t
		if (!inblk) hdr = 0
		next
	}
	if (mode == "js") {
		if (substr(t, 1, 2) == "//") next
		if (index(t, "`")) fail("backtick outside a // comment line (template literal)")
	}
	if (t ~ /\\$/) fail("trailing backslash (line continuation)")
	if (substr(t, 1, 2) == "/*") {
		inblk = opener(t)
		if (mode == "css") {
			if (FNR == 1) {
				print line
				if (inblk) hdr = 1
			}
			next
		}
		print t
		next
	}
	if (index(t, "/*") || index(t, "*/")) fail("/* or */ inside a code line (may interleave with a string)")
	if (t != "") print t
}
END {
	if (bad) exit 2
	if (inblk) fail("unterminated /* comment")
}
