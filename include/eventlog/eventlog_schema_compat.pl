#!/usr/bin/env perl
#
# Copyright (c) 2026 Netflix, Inc.
#
# SPDX-License-Identifier: BSD-2-Clause
#
# Check that EventLog schema changes keep older captures decodable.
#
# usage: eventlog_schema_compat.pl [--junit <file>] [--warn-only[=<prov>,...]]
#            <base-ref> [<head-ref>] [-- <path> ...]
#        eventlog_schema_compat.pl [--junit <file>] [--warn-only[=<prov>,...]]
#            --files <old.src> <new.src>
#
# Run from inside a git checkout.  Compares every *_eventlog_schema.src in
# <base-ref> with the same PROVIDER in <head-ref> (default: the working
# tree), optionally limited to files or directories <path> relative to
# the top of the checkout.  Errors, which exit 1:
#
#   - a provider, STRUCT, EVENT, ENUM or FLAG was removed
#   - an EVENT changed its id or its STRUCT (NONE may gain one), or two
#     events share an id
#   - an existing STRUCT field changed name or type, moved, or was removed
#     (appending fields is allowed; a varlen max may only grow)
#   - an existing field's enum_, flag_ or ntohs annotation changed (other
#     annotations, such as hex, are display-only)
#   - an ENUM or FLAG value was removed or renamed
#   - a STRUCT field has a type the generator does not know
#
# Marking an EVENT DEPRECATED is allowed; it stays in the schema.
# A changed KEYWORD value, or a removed KEYWORD, is reported as a warning.
# --warn-only reports errors as warnings for every provider, or only for
# the listed ones, for schemas that nothing decodes yet.
#

use strict;
use warnings;
use File::Spec;

# Exit 1 means a breaking change; anything that stops the check exits 2.
$SIG{__DIE__} = sub { print STDERR $_[0]; exit 2; };

# Mirrors type_size() in FreeBSD/include/eventlog/eventlog_gen.awk.
my %SCALAR_SIZE = (
	char => 1, u_char => 1, int8_t => 1, uint8_t => 1,
	short => 2, u_short => 2, int16_t => 2, uint16_t => 2,
	int => 4, u_int => 4, lwpid_t => 4, int32_t => 4, uint32_t => 4,
	long => 8, u_long => 8, size_t => 8, int64_t => 8, uint64_t => 8,
	uintptr_t => 8, intptr_t => 8, 'void*' => 8,
	in_addr_t => 4, in6_addr_t => 16,
);

my $junit;
my $files_mode = 0;
my %warn_only;
my (@args, @paths);
while (@ARGV) {
	my $a = shift @ARGV;
	if ($a eq '--') {
		@paths = map { s{/+$}{}r } @ARGV;
		last;
	} elsif ($a eq '--junit') {
		$junit = shift @ARGV // usage();
	} elsif ($a eq '--warn-only') {
		$warn_only{'*'} = 1;
	} elsif ($a =~ /^--warn-only=(.+)$/) {
		$warn_only{$_} = 1 for split(/,/, $1);
	} elsif ($a eq '--files') {
		$files_mode = 1;
	} elsif ($a =~ /^-/) {
		usage();
	} else {
		push @args, $a;
	}
}

sub usage {
	print STDERR "usage: $0 [--junit <file>] [--warn-only[=<prov>,...]] " .
	    "<base-ref> [<head-ref>] [-- <path> ...]\n";
	print STDERR "       $0 [--junit <file>] [--warn-only[=<prov>,...]] " .
	    "--files <old.src> <new.src>\n";
	exit 2;
}

sub git_lines {
	my @cmd = @_;
	open(my $fh, '-|', 'git', @cmd) or die "git @cmd: $!\n";
	my @out = <$fh>;
	close($fh) or die "git @cmd failed\n";
	chomp @out;
	return @out;
}

sub read_file {
	my ($path) = @_;
	open(my $fh, '<', $path) or die "$path: $!\n";
	local $/;
	my $s = <$fh>;
	close($fh);
	return $s;
}

sub read_ref {
	my ($ref, $path) = @_;
	return read_file($path) if !defined($ref);
	return join("\n", git_lines('show', "$ref:$path")) . "\n";
}

sub list_schemas {
	my ($ref) = @_;
	my @files = defined($ref)
	    ? git_lines('ls-tree', '-r', '--name-only', $ref)
	    : git_lines('ls-files');
	@files = grep { m{(^|/)[a-z0-9_]+_eventlog_schema\.src$} } @files;
	return @files if !@paths;
	return grep {
		my $f = $_;
		grep { $f eq $_ || index($f, "$_/") == 0 } @paths;
	} @files;
}

# Strip C comments, leaving quoted strings alone.
sub strip_comments {
	my ($s) = @_;
	my $out = '';
	while ($s =~ /\G(?:("(?:[^"\\\n]|\\.)*")|(\/\*.*?\*\/)|(.))/gcs) {
		if (defined $1) {
			$out .= $1;
		} elsif (defined $2) {
			my $c = $2;
			$out .= "\n" x ($c =~ tr/\n//);
		} else {
			$out .= $3;
		}
	}
	return $out;
}

sub parse_field {
	my ($tok, $where) = @_;
	my ($name, $rest) = split(/:/, $tok, 2);
	die "$where: bad field '$tok'\n" if !defined($rest) || $name eq '';
	my ($type, $annot) = ($rest, '');
	if ($rest =~ /^([^\[:]+(?:\[[^\]]*\])?)(?::(.*))?$/) {
		($type, $annot) = ($1, $2 // '');
	}
	my %f = (name => $name, type => $type, annot => $annot);
	if ($type =~ /^(\w+)\[(\w+):(\d+)\]$/) {
		@f{qw(elem count max)} = ($1, $2, $3);
		$f{size} = 0;
	} elsif ($type =~ /^(\w+)\[(\d+)\]$/) {
		$f{elem} = $1;
		$f{size} = exists $SCALAR_SIZE{$1} ? $SCALAR_SIZE{$1} * $2 : undef;
	} else {
		$f{elem} = $type;
		$f{size} = $SCALAR_SIZE{$type};
	}
	return \%f;
}

sub parse_schema {
	my ($text, $where) = @_;
	my %s = (structs => {}, events => {}, enums => {}, flags => {},
	    keywords => {});
	my @stmts;
	for my $line (split(/\n/, strip_comments($text))) {
		next if $line =~ m{^\s*(#|/\*|\*)};
		next if $line =~ /^VERSION\s+\d+\s*$/;
		if ($line =~ /^(PROVIDER|STRUCT|EVENT|ENUM|FLAG|KEYWORD|DEPRECATED)\b/) {
			push @stmts, $line;
		} elsif ($line =~ /^\s+\S/ && @stmts) {
			$stmts[-1] .= ' ' . $line;
		} elsif ($line =~ /\S/) {
			die "$where: unexpected line '$line'\n";
		}
	}
	for my $st (@stmts) {
		# Drop the quoted print format before splitting on whitespace.
		(my $bare = $st) =~ s/"(?:[^"\\]|\\.)*"//g;
		my ($kind, @tok) = split(' ', $bare);
		if ($kind eq 'PROVIDER') {
			$s{provider} = $tok[0];
		} elsif ($kind eq 'STRUCT') {
			my $name = shift @tok;
			my @fields = map { parse_field($_, "$where: STRUCT $name") }
			    @tok;
			my $off = 0;
			for my $f (@fields) {
				$f->{offset} = $off;
				$off = defined($off) && defined($f->{size}) ?
				    $off + $f->{size} : undef;
			}
			$s{structs}{$name} = \@fields;
		} elsif ($kind eq 'EVENT') {
			my ($name, $id, $level, $kw, $struct) = @tok;
			die "$where: bad EVENT '$st'\n" if !defined($struct);
			$s{events}{$name} = { id => num($id), struct => $struct };
		} elsif ($kind eq 'ENUM' || $kind eq 'FLAG') {
			my $name = shift @tok;
			my %v;
			for my $t (@tok) {
				my ($num, $label) = split(/:/, $t, 2);
				$v{num($num)} = $label;
			}
			$s{$kind eq 'ENUM' ? 'enums' : 'flags'}{$name} = \%v;
		} elsif ($kind eq 'KEYWORD') {
			$s{keywords}{$tok[0]} = keyword_mask($tok[1]);
		}
	}
	die "$where: no PROVIDER\n" if !defined($s{provider});
	return \%s;
}

# Values may be written in decimal or hex (0x10); compare them as numbers.
# Older schemas spell a KEYWORD in decimal: below 16 is a 1-based bit
# position, 16 and above a mask.
sub keyword_mask {
	my ($v) = @_;
	return $v =~ /^\d+$/ && $v < 16 ? 1 << ($v - 1) : num($v);
}

sub num {
	my ($v) = @_;
	return $v =~ /^0[xX][0-9a-fA-F]+$/ ? hex($v) : $v =~ /^\d+$/ ? $v + 0 : $v;
}

sub fmt_field {
	my ($f) = @_;
	return "$f->{name}:$f->{type}" . ($f->{annot} ne '' ? ":$f->{annot}" : '');
}

# The part of a field that decoding depends on: annotations that change how
# the value is interpreted count, display-only ones do not.
sub field_key {
	my ($f) = @_;
	my $a = $f->{annot} =~ /^(enum_|flag_|ntohs$)/ ? $f->{annot} : '';
	return "$f->{name}:$f->{type}:$a";
}

sub fmt_off {
	my ($f) = @_;
	return defined($f->{offset}) ? "offset $f->{offset}" : 'offset ?';
}

sub check_types {
	my ($new, $err) = @_;
	for my $name (sort keys %{$new->{structs}}) {
		for my $f (@{$new->{structs}{$name}}) {
			$err->("STRUCT $name field '$f->{name}' has unknown type " .
			    "'$f->{type}'") if !exists $SCALAR_SIZE{$f->{elem}};
		}
	}
}

sub compare {
	my ($old, $new, $err, $warn) = @_;

	for my $name (sort keys %{$old->{structs}}) {
		my $of = $old->{structs}{$name};
		my $nf = $new->{structs}{$name};
		if (!$nf) {
			$err->("STRUCT $name was removed");
			next;
		}
		for my $i (0 .. $#$of) {
			my ($o, $n) = ($of->[$i], $nf->[$i]);
			my $what = "STRUCT $name field $i '$o->{name}' (" .
			    fmt_off($o) . ")";
			my $why;
			if (!$n) {
				$why = 'was removed';
			} elsif (defined($o->{max}) && defined($n->{max}) &&
			    $o->{name} eq $n->{name} && $o->{elem} eq $n->{elem} &&
			    $o->{count} eq $n->{count} &&
			    field_key({%$o, type => ''}) eq
			    field_key({%$n, type => ''})) {
				$why = "varlen max shrank from $o->{max} to $n->{max}"
				    if $n->{max} < $o->{max};
			} elsif (field_key($o) ne field_key($n)) {
				$why = "changed from '" . fmt_field($o) . "' to '" .
				    fmt_field($n) . "'";
			} elsif (defined($o->{offset}) && defined($n->{offset}) &&
			    $o->{offset} != $n->{offset}) {
				$why = 'moved to ' . fmt_off($n);
			}
			next if !defined($why);
			# Later fields usually differ only because this one shifted.
			my $rest = $#$of - $i;
			$err->("$what $why" . ($rest ? " ($rest later field(s) " .
			    "not compared)" : ''));
			last;
		}
	}

	my %new_by_id;
	for my $name (keys %{$new->{events}}) {
		push @{$new_by_id{$new->{events}{$name}{id}}}, $name;
	}
	for my $id (sort { $a <=> $b } keys %new_by_id) {
		my @n = sort @{$new_by_id{$id}};
		$err->("EVENT id $id is used by more than one event: @n")
		    if @n > 1;
	}
	for my $name (sort keys %{$old->{events}}) {
		my $o = $old->{events}{$name};
		my $n = $new->{events}{$name};
		if (!$n) {
			my $reuse = $new_by_id{$o->{id}};
			$err->("EVENT $name (id $o->{id}) was removed" .
			    ($reuse ? "; id $o->{id} is now @$reuse" : ''));
			next;
		}
		$err->("EVENT $name changed id from $o->{id} to $n->{id}")
		    if $o->{id} ne $n->{id};
		# A NONE event gaining a STRUCT is an append to an empty payload.
		$err->("EVENT $name changed STRUCT from $o->{struct} to " .
		    "$n->{struct}") if $o->{struct} ne $n->{struct} &&
		    $o->{struct} ne 'NONE';
	}

	for my $kind (qw(enums flags)) {
		my $label = $kind eq 'enums' ? 'ENUM' : 'FLAG';
		for my $name (sort keys %{$old->{$kind}}) {
			my $o = $old->{$kind}{$name};
			my $n = $new->{$kind}{$name};
			if (!$n) {
				$err->("$label $name was removed");
				next;
			}
			for my $v (sort keys %$o) {
				if (!exists $n->{$v}) {
					$err->("$label $name value $v ($o->{$v}) " .
					    "was removed");
				} elsif ($n->{$v} ne $o->{$v}) {
					$err->("$label $name value $v was renamed " .
					    "from $o->{$v} to $n->{$v}");
				}
			}
		}
	}

	for my $name (sort keys %{$old->{keywords}}) {
		my $o = $old->{keywords}{$name};
		my $n = $new->{keywords}{$name};
		if (!defined($n)) {
			$warn->("KEYWORD $name ($o) was removed");
		} elsif ($n ne $o) {
			$warn->("KEYWORD $name changed value from $o to $n");
		}
	}
}

sub xml_escape {
	my ($s) = @_;
	$s =~ s/&/&amp;/g;
	$s =~ s/</&lt;/g;
	$s =~ s/>/&gt;/g;
	$s =~ s/"/&quot;/g;
	return $s;
}

# Collect (provider => [path, text]) for both sides.
my (%old, %new);
if ($files_mode) {
	usage() if @args != 2;
	my $o = parse_schema(read_file($args[0]), $args[0]);
	my $n = parse_schema(read_file($args[1]), $args[1]);
	$old{$o->{provider}} = [$args[0], $o];
	$new{$n->{provider}} = [$args[1], $n];
} else {
	usage() if @args < 1 || @args > 2;
	my ($base, $head) = @args;
	$junit = File::Spec->rel2abs($junit) if defined($junit);
	# Schema paths and <path>s are relative to the top of the checkout.
	my ($top) = git_lines('rev-parse', '--show-toplevel');
	chdir($top) or die "$top: $!\n";
	for my $p (list_schemas($base)) {
		my $s = parse_schema(read_ref($base, $p), "$base:$p");
		$old{$s->{provider}} = [$p, $s];
	}
	for my $p (list_schemas($head)) {
		next if !defined($head) && !-e $p;
		my $s = parse_schema(read_ref($head, $p),
		    defined($head) ? "$head:$p" : $p);
		die "$p: PROVIDER $s->{provider} is also defined in " .
		    "$new{$s->{provider}}[0]\n" if $new{$s->{provider}};
		$new{$s->{provider}} = [$p, $s];
	}
}

my (%errors, %warnings, $nerrors);
my @provs = sort keys %{{%old, %new}};
for my $prov (@provs) {
	my $path = ($old{$prov} // $new{$prov})->[0];
	my $warn = sub {
		push @{$warnings{$prov}}, $_[0];
		print "WARNING: $prov ($path): $_[0]\n";
	};
	my $fail = sub {
		push @{$errors{$prov}}, $_[0];
		print "ERROR: $prov ($path): $_[0]\n";
		$nerrors++;
	};
	my $err = sub {
		return $warn->("$_[0] (allowed by --warn-only)")
		    if $warn_only{'*'} || $warn_only{$prov};
		$fail->($_[0]);
	};
	# The generator rejects unknown types, so --warn-only does not apply.
	check_types($new{$prov}[1], $fail) if $new{$prov};
	next if !$old{$prov};
	if (!$new{$prov}) {
		$err->("PROVIDER $prov was removed");
		next;
	}
	compare($old{$prov}[1], $new{$prov}[1], $err, $warn);
}
my $nprov = scalar(@provs);
printf("total: %d error(s) in %d provider(s) checked\n", $nerrors // 0,
    $nprov);

if (defined($junit)) {
	open(my $fh, '>', $junit) or die "$junit: $!\n";
	my $nfail = grep { $errors{$_} } @provs;
	print $fh qq{<?xml version="1.0" encoding="UTF-8"?>\n};
	print $fh qq{<testsuite name="eventlog_schema" tests="$nprov" } .
	    qq{failures="$nfail">\n};
	for my $prov (@provs) {
		print $fh qq{<testcase classname="eventlog_schema" } .
		    qq{name="} . xml_escape($prov) . qq{">\n};
		if ($errors{$prov}) {
			my $n = @{$errors{$prov}};
			print $fh qq{<failure message="$n breaking schema } .
			    qq{change(s)">} .
			    xml_escape(join("\n", @{$errors{$prov}})) .
			    "</failure>\n";
		}
		if ($warnings{$prov}) {
			print $fh '<system-out>' .
			    xml_escape(join("\n", @{$warnings{$prov}})) .
			    "</system-out>\n";
		}
		print $fh "</testcase>\n";
	}
	print $fh "</testsuite>\n";
	close($fh);
}

exit($nerrors ? 1 : 0);
