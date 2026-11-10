#!/usr/bin/awk -f

#-
# Copyright (c) 2026 Netflix, Inc.
#
# SPDX-License-Identifier: BSD-2-Clause
#
# Generate an EventLog producer header from a provider schema.
#
# usage: awk -f eventlog_gen.awk <schema.src> -h [-o <outfile>]
#        awk -v outdir=<dir> -f eventlog_gen.awk <schema.src> -h
#
# The output is <provider>_eventlog.h: payload structs, constants, and the
# per-event _ENABLED/_LOG/_LOG_ALWAYS macros.  It also embeds a flat "decode
# blob" image of the schema (see sys/sys/eventlog_decode.h), compiled only
# where <PROVIDER>_EVENTLOG_DEFINE_DECODE_BLOB is defined, so each provider
# registration site carries the schema matching the events it emits.
#
# The schema format is described in eventlog_schema(5).
#

function usage()
{
	print "usage: eventlog_gen.awk <schema.src> -h [-o <outfile>]";
	print "  -h  Generate producer header (for event producers)";
	print "  -o  Write output to <outfile> instead of a provider-derived name";
	exit 1;
}

function die(msg)
{
	if (errline)
		printf "eventlog_gen.awk: %s:%d: %s\n", FILENAME, errline, msg > "/dev/stderr";
	else
		printf "eventlog_gen.awk: %s: %s\n", FILENAME, msg > "/dev/stderr";
	failed = 1;
	exit 1;
}

function printh(s)
{
	print s > hfile;
}

BEGIN {
	for (i = 1; i < ARGC; i++) {
		if (ARGV[i] == "-h") {
			opt_h = 1;
			ARGV[i] = "";
		} else if (ARGV[i] == "-o") {
			ARGV[i] = "";
			if (++i >= ARGC)
				usage();
			outfile = ARGV[i];
			ARGV[i] = "";
		} else if (ARGV[i] ~ /^-/) {
			usage();
		} else if (srcfile == "") {
			srcfile = ARGV[i];
		}
	}
	if (!opt_h || srcfile == "")
		usage();

	split("hex ntohs enum flag", lv, " ");
	for (i = 1; i in lv; i++)
		ann_code[lv[i]] = i;
	split("ERROR WARN INFO VERBOSE TRACE", lv, " ");
	for (i = 1; i in lv; i++)
		levelnum[lv[i]] = i;
	for (i = 1; i < 256; i++)
		ord[sprintf("%c", i)] = i;
}

#
# Parsing.  Continuation lines are joined onto the pending directive, which
# is handed to parse_record() once the next non-continuation line arrives.
#

/^[ \t]/ && rec != "" {
	rec = rec " " $0;
	next;
}

{
	flush_record();
}

/^[ \t]*($|#|\/\/|\/\*|\*)/ {
	next;
}

/^[ \t]/ {
	errline = FNR;
	die("Continuation line without a directive");
}

{
	rec = $0;
	recline = FNR;
}

function flush_record()
{
	if (rec == "")
		return;
	errline = recline;
	parse_record(rec);
	errline = 0;
	rec = "";
}

function parse_record(line,   f, n)
{
	n = split(line, f);
	if (f[1] == "VERSION")
		parse_version(f, n);
	else if (f[1] == "PROVIDER")
		parse_provider(f, n);
	else if (f[1] == "KEYWORD")
		parse_keyword(f, n);
	else if (f[1] == "ENUM")
		parse_values(f, n, "ENUM");
	else if (f[1] == "FLAG")
		parse_values(f, n, "FLAG");
	else if (f[1] == "STRUCT")
		parse_struct(f, n);
	else if (f[1] == "EVENT")
		parse_event(f, n);
	else if (f[1] == "DEPRECATED")
		parse_deprecated(f, n);
	else
		die("Unknown directive: " f[1]);
}

function parse_provider(f, n,   base)
{
	if (n < 2)
		die("Invalid PROVIDER line: expected PROVIDER <name>");
	if (provider != "")
		die("PROVIDER already defined");
	provider = f[2];

	# Generated file names come from the schema file name and symbol
	# prefixes from PROVIDER, so the two must agree.
	base = FILENAME;
	sub(/.*\//, "", base);
	if (sub(/_eventlog_schema\.src$/, "", base) && tolower(provider) != base)
		die("PROVIDER \"" provider "\" does not match file name; expected \"" base "\"");
}

# VERSION 1 (the default) also takes a decimal KEYWORD value: below 16
# a 1-based bit position, otherwise a mask.  VERSION 2 takes hex masks only.
function parse_version(f, n)
{
	if (n != 2 || f[2] !~ /^[0-9]+$/)
		die("Invalid VERSION line: expected VERSION <number>");
	if (version || provider != "")
		die("VERSION must appear once, before PROVIDER");
	if (f[2] + 0 < 1 || f[2] + 0 > 2)
		die("schema VERSION " f[2] " is not supported by this eventlog_gen.awk");
	version = f[2] + 0;
}

function parse_keyword(f, n,   v)
{
	if (n < 3)
		die("Invalid KEYWORD line: expected KEYWORD <name> <value>");
	v = f[3];
	if (v ~ /^[0-9]+$/ && version < 2)
		v = sprintf("0x%04x", v + 0 < 16 ? 2 ^ (v - 1) : v + 0);
	if (v !~ /^0x[0-9a-fA-F]+$/)
		die("KEYWORD " f[2] " value " f[3] " must be a hex mask such as 0x0004");
	add_keyword(f[2], v);
}

function add_keyword(name, value)
{
	nkeywords++;
	kw_name[nkeywords] = name;
	kw_value[nkeywords] = value;
	if (!(name in kw_idx))
		kw_idx[name] = nkeywords;
}

# ENUM and FLAG share a syntax and a table, keyed by kind.
function parse_values(f, n, kind,   i, k, p)
{
	if (n < 2)
		die("Invalid " kind " line: expected " kind " <name> [<value1>:<name1> ...]");
	k = ++nsets[kind];
	set_name[kind, k] = f[2];
	set_n[kind, k] = 0;
	if (!((kind, f[2]) in set_idx))
		set_idx[kind, f[2]] = k;
	for (i = 3; i <= n; i++) {
		if (split(f[i], p, ":") != 2)
			die("Invalid " tolower(kind) " value definition: " f[i] " (expected value:name)");
		k = ++set_n[kind, nsets[kind]];
		set_num[kind, nsets[kind], k] = p[1];
		set_sym[kind, nsets[kind], k] = p[2];
	}
}

function parse_event(f, n,   i, fmt)
{
	if (n < 7)
		die("Invalid EVENT line: expected at least 7 fields (name id level keywords struct format)");
	fmt = f[7];
	for (i = 8; i <= n; i++)
		fmt = fmt " " f[i];
	gsub(/^"|"$/, "", fmt);
	if (!(f[4] in levelnum))
		die("Unknown level " f[4] " for event " f[2]);
	add_event(f[2], f[3], f[4], f[5], f[6], fmt);
}

function add_event(name, id, level, kw, sname, fmt)
{
	nevents++;
	ev_name[nevents] = name;
	ev_id[nevents] = id;
	ev_level[nevents] = level;
	ev_kw[nevents] = kw;
	ev_struct[nevents] = sname;
	ev_fmt[nevents] = fmt;
	if (!(name in ev_idx))
		ev_idx[name] = nevents;
}

function parse_deprecated(f, n,   i)
{
	if (n < 2)
		die("Invalid DEPRECATED line: expected DEPRECATED <event> ...");
	for (i = 2; i <= n; i++)
		deprecated[f[i]] = 1;
}

function add_struct(name)
{
	nstructs++;
	struct_name[nstructs] = name;
	if (!(name in struct_idx))
		struct_idx[name] = nstructs;
	return nstructs;
}

function is_char_array(t)
{
	return t ~ /^char\[[0-9]+\]$/;
}

function char_array_len(t)
{
	return substr(t, 6, length(t) - 6) + 0;
}

function parse_struct(f, n,   s, i, k, nf, p, b, name, type, ann, cnt, max)
{
	if (n < 2)
		die("Invalid STRUCT line: expected STRUCT <name> [<field1>:<type1> ...]");
	s = add_struct(f[2]);
	nf = 0;
	for (i = 3; i <= n; i++) {
		nf++;
		# name:type[countfield:max] is a varlen array; char[N] has no ':'
		# inside its brackets and parses as a plain field.
		if ((b = index(f[i], "[")) && substr(f[i], length(f[i])) != "]")
			die("Invalid bracketed field: " f[i] " (missing ']')");
		if (b && index(substr(f[i], b), ":")) {
			if (split(substr(f[i], 1, b - 1), p, ":") != 2)
				die("Invalid varlen field: " f[i] " (expected name:type[countfield:max])");
			name = p[1];
			type = p[2];
			if (split(substr(f[i], b + 1, length(f[i]) - b - 1), p, ":") != 2)
				die("Invalid varlen field: " f[i] " (expected [countfield:max])");
			cnt = p[1];
			max = p[2];
			if (max !~ /^[0-9]+$/ || max + 0 == 0)
				die("Invalid varlen max: " max " (must be positive integer)");
			if (type == "char" || is_char_array(type))
				die("Varlen field " name " may not use char/char[] element type");
			if (struct_varlen[s])
				die("Varlen field in STRUCT " f[2] " must be the last field");
			struct_varlen[s] = nf;
			field_count[s, nf] = cnt;
			field_max[s, nf] = max + 0;
		} else {
			k = split(f[i], p, ":");
			if (k < 2 || k > 3)
				die("Invalid field definition: " f[i] " (expected field:type[:enum_or_flag_or_hex])");
			name = p[1];
			type = p[2];
			ann = p[3];
			if (ann ~ /^(enum|flag)_/) {
				field_ref[s, nf] = substr(ann, 6);
				ann = substr(ann, 1, 4);
			}
			field_ann[s, nf] = ann;
			if (ann != "" && ann !~ /^(hex|ntohs|enum|flag)$/)
				die("Invalid annotation: " ann " (expected hex, ntohs, enum_<name>, or flag_<name>)");
		}
		field_name[s, nf] = name;
		field_type[s, nf] = type;
	}
	struct_nf[s] = nf;

	if ((i = struct_varlen[s]) == 0)
		return;
	if (i != nf)
		die("Varlen field in STRUCT " f[2] " must be the last field");
	cnt = field_count[s, i];
	for (i = 1; i < nf; i++)
		if (field_name[s, i] == cnt)
			break;
	if (i == nf)
		die("Varlen count field '" cnt "' not found in STRUCT " f[2]);
	type = field_type[s, i];
	if (type !~ /^(uint(8|16|32|64)_t|u_char|u_short|u_int|u_long|size_t)$/)
		die("Varlen count field '" cnt "' must be an unsigned scalar (got " type ")");
	struct_count_idx[s] = i;
}

#
# Lookups and numeric helpers.  one-true-awk has no strtonum() or or(), and
# evaluates "0x10"+0 as 0, so hex and bitwise math are done by hand.
#

function lookup(map, key)
{
	return (key in map) ? map[key] : 0;
}

function parse_hex(s,   n, i, d)
{
	sub(/^0[xX]/, "", s);
	n = 0;
	for (i = 1; i <= length(s); i++) {
		d = index("0123456789abcdef", tolower(substr(s, i, 1))) - 1;
		if (d < 0)
			break;
		n = n * 16 + d;
	}
	return n;
}

function to_num(s)
{
	if (s ~ /^0[xX][0-9a-fA-F]+$/)
		return parse_hex(s);
	return s + 0;
}

function bor(a, b,   r, bit)
{
	r = 0;
	for (bit = 1; a > 0 || b > 0; bit *= 2) {
		if (a % 2 == 1 || b % 2 == 1)
			r += bit;
		a = int(a / 2);
		b = int(b / 2);
	}
	return r;
}

# Split an event's comma-separated keyword list into kw[name] = 1.
function event_keyword_set(e, kw,   n, t, i)
{
	n = split(ev_kw[e], t, ",");
	for (i = 1; i <= n; i++)
		if (t[i] != "")
			kw[t[i]] = 1;
}

function type_size(t)
{
	if (t ~ /^(u?int8_t|char|u_char)$/)
		return 1;
	if (t ~ /^(u?int16_t|short|u_short)$/)
		return 2;
	if (t ~ /^(u?int32_t|int|u_int|lwpid_t|in_addr_t|struct in_addr)$/)
		return 4;
	if (t ~ /^(u?int64_t|long|u_long|size_t|u?intptr_t|void ?\*)$/)
		return 8;
	if (t == "in6_addr_t" || t == "struct in6_addr")
		return 16;
	if (is_char_array(t))
		return char_array_len(t);
	die("Unknown type: " t);
}

# EVENTLOG_DECODE_TYPE_* code, see eventlog_decode.h.
function type_code(t)
{
	if (t == "uint8_t" || t == "u_char")		return 1;
	if (t == "uint16_t" || t == "u_short")		return 2;
	if (t ~ /^(uint32_t|u_int|lwpid_t)$/)		return 3;
	if (t ~ /^(uint64_t|u_long|size_t|u?intptr_t)$/) return 4;
	if (t == "int8_t" || t == "char")		return 5;
	if (t == "int16_t" || t == "short")		return 6;
	if (t == "int32_t" || t == "int")		return 7;
	if (t == "int64_t" || t == "long")		return 8;
	if (t ~ /^void ?\*$/)				return 9;
	if (t == "in_addr_t" || t == "struct in_addr")	return 10;
	if (t == "in6_addr_t" || t == "struct in6_addr") return 11;
	if (is_char_array(t))				return 12;
	return 3;
}

#
# Schema completion and checks, run before any output is written.
#

function add_session_defaults(   s)
{
	if (!lookup(kw_idx, "SESSION"))
		add_keyword("SESSION", "0x80000000");
	if (!lookup(struct_idx, "SESSION_CREATE")) {
		s = add_struct("SESSION_CREATE");
		field_name[s, 1] = "_unused";
		field_type[s, 1] = "uint8_t";
		struct_nf[s] = 1;
	}
	if (!lookup(ev_idx, "SESSION_CREATE"))
		add_event("SESSION_CREATE", 4294967294, "INFO", "SESSION", "SESSION_CREATE", "Session created");
	if (!lookup(ev_idx, "SESSION_END"))
		add_event("SESSION_END", 4294967295, "INFO", "SESSION", "NONE", "Session ended");
	if (!lookup(ev_idx, "DUMP_COMPLETE"))
		add_event("DUMP_COMPLETE", 4294967293, "INFO", "SESSION", "NONE", "Dump complete");
}

function check_schema(   e, s, k, kw, j)
{
	for (k in deprecated) {
		if (!(e = lookup(ev_idx, k)))
			die("DEPRECATED event " k " is not defined");
		ev_dep[e] = 1;
	}
	for (e = 1; e <= nevents; e++) {
		s = ev_struct[e];
		if (s != "NONE" && !(ev_sidx[e] = lookup(struct_idx, s)))
			die("Struct " s " not found for event " ev_name[e]);
		split("", kw);
		event_keyword_set(e, kw);
		for (k in kw)
			if (!lookup(kw_idx, k))
				die("Unknown keyword in event " ev_name[e] ": " k);
	}
	for (s = 1; s <= nstructs; s++) {
		for (j = 1; j <= struct_nf[s]; j++) {
			type_size(field_type[s, j]);
			k = toupper(field_ann[s, j]);
			if ((k == "ENUM" || k == "FLAG") &&
			    !lookup(set_idx, k SUBSEP field_ref[s, j]))
				die("Unknown " k " " field_ref[s, j] " in STRUCT " struct_name[s]);
		}
	}
}

#
# Decode blob, see sys/sys/eventlog_decode.h for the layout.
#

function emit_byte(v)
{
	blob[nblob++] = int(to_num(v)) % 256;
}

function emit_u16(v)
{
	v = to_num(v);
	emit_byte(v % 256);
	emit_byte(int(v / 256) % 256);
}

function emit_u32(v,   i)
{
	v = to_num(v);
	for (i = 0; i < 4; i++) {
		emit_byte(v % 256);
		v = int(v / 256);
	}
}

function emit_str(s,   i)
{
	emit_u16(length(s));
	for (i = 1; i <= length(s); i++)
		emit_byte(ord[substr(s, i, 1)]);
}

function emit_set(kind,   k, j)
{
	for (k = 1; k <= nsets[kind]; k++) {
		emit_str(set_name[kind, k]);
		emit_u16(set_n[kind, k]);
		for (j = 1; j <= set_n[kind, k]; j++) {
			emit_u32(set_num[kind, k, j]);
			emit_str(set_sym[kind, k, j]);
		}
	}
}

function event_mask(e,   kw, j, v)
{
	event_keyword_set(e, kw);
	v = 0;
	for (j = 1; j <= nkeywords; j++)
		if (kw_name[j] in kw)
			v = bor(v, parse_hex(kw_value[j]));
	return v;
}

function build_blob(   i, j, s, t, off, ann, ai, live, dead, nlive, nb, bidx)
{
	# Deprecated events, and structs only they use, stay out of the blob.
	for (i = 1; i <= nevents; i++) {
		s = ev_sidx[i];
		if (ev_dep[i])
			dead[s] = 1;
		else {
			live[s] = 1;
			nlive++;
		}
	}
	for (i = 1; i <= nstructs; i++)
		if (!dead[i] || live[i])
			bidx[i] = ++nb;

	# "EDB1", version 1, 8-byte words, little-endian, reserved.
	emit_byte(69); emit_byte(68); emit_byte(66); emit_byte(49);
	emit_u16(1);
	emit_byte(8);
	emit_byte(0);
	emit_u16(0);
	emit_str(tolower(provider));
	emit_u16(nkeywords);
	emit_u16(nsets["ENUM"]);
	emit_u16(nsets["FLAG"]);
	emit_u16(nb);
	emit_u16(nlive);

	for (i = 1; i <= nkeywords; i++) {
		emit_str(kw_name[i]);
		emit_u32(kw_value[i]);
	}
	emit_set("ENUM");
	emit_set("FLAG");

	for (i = 1; i <= nstructs; i++) {
		if (!(i in bidx))
			continue;
		emit_str(struct_name[i]);
		emit_u16(struct_nf[i]);
		off = 0;
		for (j = 1; j <= struct_nf[i]; j++) {
			t = field_type[i, j];
			emit_str(field_name[i, j]);
			emit_byte(type_code(t));
			ann = field_ann[i, j];
			emit_byte(ann_code[ann]);
			emit_u16(lookup(set_idx, toupper(ann) SUBSEP field_ref[i, j]));
			emit_u16(is_char_array(t) ? char_array_len(t) : 0);
			emit_u16(off);
			if (struct_varlen[i] == j) {
				emit_byte(1);
				emit_u16(struct_count_idx[i]);
				emit_u16(field_max[i, j]);
			} else {
				emit_byte(0);
				emit_u16(0);
				emit_u16(0);
			}
			off += type_size(t);
		}
	}

	for (i = 1; i <= nevents; i++) {
		if (ev_dep[i])
			continue;
		s = ev_sidx[i];
		emit_u32(ev_id[i]);
		emit_str(ev_name[i]);
		emit_byte(levelnum[ev_level[i]]);
		emit_u32(event_mask(i));
		emit_u16(s ? bidx[s] : 0);
		emit_str(ev_fmt[i]);
	}
}

#
# Header output.  P and p are the upper- and lower-case symbol prefixes.
#

function emit_preamble(   base, i, j, t, inet, str, iov)
{
	base = srcfile;
	sub(/.*\//, "", base);
	printh("/*");
	printh(" * THIS FILE AUTOMATICALLY GENERATED.  DO NOT EDIT.");
	printh(" *");
	printh(" * Generated from " base);
	printh(" * by eventlog_gen.awk");
	printh(" */");
	printh("");
	printh("#ifndef _" P "H_");
	printh("#define _" P "H_");
	printh("");
	printh("#include <sys/eventlog.h>");
	for (i = 1; i <= nstructs; i++) {
		if (struct_varlen[i])
			iov = 1;
		for (j = 1; j <= struct_nf[i]; j++) {
			t = field_type[i, j];
			if (t ~ /^(in6?_addr_t|struct in6?_addr)$/)
				inet = 1;
			if (is_char_array(t))
				str = 1;
		}
	}
	if (inet)
		printh("#include <netinet/in.h>");
	if (str || iov) {
		printh("#if defined(_KERNEL)");
		printh("#include <sys/libkern.h>");
		printh("#else");
		printh("#include <string.h>");
		printh("#include <strings.h>");
		printh("#endif");
	}
	if (iov)
		printh("#include <sys/uio.h>");
	printh("");
}

function emit_blob(   i, line, guard)
{
	guard = P "DEFINE_DECODE_BLOB";
	printh("/*");
	printh(" * Flat decode-blob image of the " lp " provider schema (see");
	printh(" * sys/sys/eventlog_decode.h).  Define " guard);
	printh(" * to compile this private copy into a provider registration site;");
	printh(" * each site carries its own copy so the schema_id it registers");
	printh(" * matches the events it emits, even when built out of band from the");
	printh(" * running kernel.");
	printh(" */");
	printh("#ifdef " guard);
	printh("static const unsigned char " p "decode_blob[] = {");
	for (i = 0; i < nblob; i++) {
		line = line sprintf("0x%02x, ", blob[i]);
		if (i % 12 == 11 || i == nblob - 1) {
			printh("\t" line);
			line = "";
		}
	}
	printh("};");
	printh("static const unsigned int " p "decode_blob_size = " nblob ";");
	printh("#endif");
	printh("");
}

# Varlen arrays travel after the packed head on the wire and are read back
# with a generated accessor rather than a flexible array member.
function emit_structs(   i, j, n, sn, t, v, vt, vmax)
{
	printh("/* Event data structures */");
	for (i = 1; i <= nstructs; i++) {
		sn = tolower(struct_name[i]);
		printh("struct " p sn " {");
		for (j = 1; j <= struct_nf[i]; j++) {
			n = field_name[i, j];
			t = field_type[i, j];
			if (struct_varlen[i] == j)
				printh("\t/* Followed on the wire by " t " " n "[" \
				    field_count[i, j] "]; max " \
				    field_max[i, j] " elements */");
			else if (is_char_array(t))
				printh("\tchar\t" n "[" char_array_len(t) "];");
			else
				printh("\t" c_type(t) "\t" n ";");
		}
		printh("} __packed;");
		if ((v = struct_varlen[i])) {
			n = field_name[i, v];
			vt = field_type[i, v];
			vmax = varlen_max_macro(i);
			printh("#define\t" vmax "\t" field_max[i, v]);
			printh("");
			printh("/* Copy " n "[] out of a payload; returns the count, or 0 if malformed. */");
			printh("static inline size_t");
			printh(p sn "_" tolower(n) "(const struct " p sn " *evt, size_t payload_size, " vt " *out)");
			printh("{");
			printh("\tsize_t __head = sizeof(*evt);");
			printh("\tsize_t __n = (size_t)evt->" field_count[i, v] ";");
			printh("\tif (__n > " vmax ")");
			printh("\t\treturn 0;");
			printh("\tif (payload_size < __head + __n * sizeof(" vt "))");
			printh("\t\treturn 0;");
			printh("\tmemcpy(out, (const char *)evt + __head, __n * sizeof(" vt "));");
			printh("\treturn __n;");
			printh("}");
		}
		printh("");
	}
}

function c_type(t)
{
	if (t == "in_addr_t")
		return "struct in_addr";
	if (t == "in6_addr_t")
		return "struct in6_addr";
	return t;
}

function varlen_max_macro(s)
{
	return P toupper(struct_name[s]) "_" \
	    toupper(field_name[s, struct_varlen[s]]) "_MAX";
}

function emit_constants(   i, j)
{
	printh("/* Event keyword flags */");
	for (i = 1; i <= nkeywords; i++)
		printh("#define\t" P "KEYWORD_" kw_name[i] "\t" kw_value[i]);
	printh("");

	if (nsets["ENUM"]) {
		printh("/* Enum constant definitions */");
		for (i = 1; i <= nsets["ENUM"]; i++)
			for (j = 1; j <= set_n["ENUM", i]; j++)
				printh("#define\t" P toupper(set_name["ENUM", i]) "_" \
				    toupper(set_sym["ENUM", i, j]) "\t" set_num["ENUM", i, j]);
		printh("");
	}

	if (nsets["FLAG"]) {
		printh("/* Flag constant definitions */");
		for (i = 1; i <= nsets["FLAG"]; i++)
			for (j = 1; j <= set_n["FLAG", i]; j++)
				printh("#define\t" P "FLAG_" toupper(set_sym["FLAG", i, j]) \
				    "\t" set_num["FLAG", i, j]);
		printh("");
	}

	printh("/* Event ID constants */");
	for (i = 1; i <= nevents; i++)
		printh("#define\t" P ev_name[i] "_ID\t" ev_id[i]);
	printh("");
}

# Fill one field of the on-stack payload from macro argument __<name>.
function emit_assign(s, j, count,   n)
{
	n = field_name[s, j];
	if (is_char_array(field_type[s, j]))
		printh("\tEVENTLOG_COPY_STR(__evt." n ", (__" n ")); \\");
	else if (n == count)
		printh("\t__evt." n " = __n; \\");
	else
		printh("\t__evt." n " = (__" n "); \\");
}

function emit_event(e,   name, E, lvl, kw, kwset, j, s, nf, v, args, proto, vf, vmax)
{
	name = ev_name[e];
	E = P name;
	lvl = "EVENTLOG_LEVEL_" ev_level[e];
	event_keyword_set(e, kwset);
	for (j = 1; j <= nkeywords; j++)
		if (kw_name[j] in kwset)
			kw = kw (kw == "" ? "" : " | ") P "KEYWORD_" kw_name[j];
	if (kw == "")
		kw = "0";

	if (ev_dep[e]) {
		v = "_Pragma(\"GCC error \\\"" UP " " name " is DEPRECATED\\\"\")";
		printh("/* " name ": deprecated */");
		printh("#define " E "_ENABLED(...) " v " 0");
		printh("#define " E "_LOG_ALWAYS(...) " v);
		printh("#define " E "_LOG(...) " v);
		printh("");
		return;
	}

	# Macro arguments get a __ prefix so they cannot collide with the
	# payload's field names.
	args = "__session";
	proto = "struct eventlog_session *session";
	s = ev_sidx[e];
	nf = s ? struct_nf[s] : 0;
	for (j = 1; j <= nf; j++) {
		args = args ", __" field_name[s, j];
		proto = proto ", " (struct_varlen[s] == j ? "const " : "") \
		    field_type[s, j] " " \
		    (struct_varlen[s] == j ? "*" : "") field_name[s, j];
	}

	printh("/* " name "(" proto ") */");
	printh("#define " E "_ENABLED(__session) \\");
	printh("\tEVENTLOG_ENABLED(__session, " lvl ", " kw ")");
	printh("#define " E "_LOG(" args ") do { \\");
	printh("\tif (" E "_ENABLED(__session)) \\");
	printh("\t\t" E "_LOG_ALWAYS(" args "); \\");
	printh("} while (0)");
	printh("#define " E "_LOG_ALWAYS(" args ") do { \\");
	if (!s) {
		printh("\teventlog_event_write(__session, " E "_ID, " lvl ", \\");
		printh("\t    " kw ", NULL, 0); \\");
	} else if ((vf = struct_varlen[s])) {
		# Gather the fixed part and the caller's array straight into
		# the ring buffer.
		vmax = varlen_max_macro(s);
		printh("\tstruct " p tolower(struct_name[s]) " __evt; \\");
		printh("\tstruct iovec __iov[2]; \\");
		printh("\tsize_t __n = (size_t)(__" field_count[s, vf] "); \\");
		printh("\tif (__n > " vmax ") \\");
		printh("\t\t__n = " vmax "; \\");
		for (j = 1; j < nf; j++)
			emit_assign(s, j, field_count[s, vf]);
		printh("\t__iov[0].iov_base = &__evt; \\");
		printh("\t__iov[0].iov_len = sizeof(__evt); \\");
		printh("\t__iov[1].iov_base = __DECONST(void *, (__" field_name[s, vf] ")); \\");
		printh("\t__iov[1].iov_len = __n * sizeof(" field_type[s, vf] "); \\");
		printh("\teventlog_event_write_gather(__session, " E "_ID, " lvl ", \\");
		printh("\t    " kw ", __iov, 2); \\");
	} else {
		printh("\tstruct " p tolower(struct_name[s]) " __evt; \\");
		for (j = 1; j <= nf; j++)
			emit_assign(s, j, "");
		printh("\teventlog_event_write(__session, " E "_ID, " lvl ", \\");
		printh("\t    " kw ", &__evt, sizeof(__evt)); \\");
	}
	printh("} while (0)");
	printh("");
}

END {
	if (failed)
		exit 1;
	flush_record();
	if (provider == "")
		die("PROVIDER must be defined at the beginning of the schema file");
	if (nevents == 0)
		die("No events found in schema file");

	add_session_defaults();
	check_schema();
	build_blob();

	UP = toupper(provider);
	lp = tolower(provider);
	P = UP "_EVENTLOG_";
	p = lp "_eventlog_";
	if (outfile != "")
		hfile = outfile;
	else
		hfile = (outdir != "" ? outdir "/" : "") lp "_eventlog.h";

	emit_preamble();
	emit_blob();
	emit_structs();
	emit_constants();
	printh("/* Events */");
	printh("");
	for (i = 1; i <= nevents; i++)
		emit_event(i);
	printh("#endif /* _" P "H_ */");
}
