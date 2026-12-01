#!/usr/bin/perl
# SPDX-License-Identifier: Apache-2.0
# Differential check of the VM configuration filter against the parser and the
# restore of Proxmox VE. Runs on a Proxmox VE node, where PVE::QemuServer is
# installed:
#
#   perl check-filtered-vm-config.pl corpus.jsonl
#
# Each line of the corpus is a JSON object as the ignored test
# vm_guest_config_corpus_dump of lodestore-format writes it: input, disks
# (name, size), vmid, target (or null), bridges, storages (id, images, iso; or
# null), storage and output, the text the filter printed. For every output:
#
#  1. parse_vm_config reads it without a warning, with no snapshot and no
#     pending section;
#  2. the #qmdump#map lines become the map of the restore, as parse_backup_hints
#     reads them, and every other line goes through restore_update_config_line
#     (unique when the case has no target); the result parses again;
#  3. each volume of the result is a volume of the map, none, an ISO of a
#     storage with iso, or the cloud-init volume of the VMID; no path is
#     absolute; every slot of the map has a live line of the disk with the
#     volume of the map (Proxmox VE did not comment it out and did not skip it);
#     lodestore-unmapped- is gone;
#  4. there is no args, hookscript, cicustom, hostpci, usb, parallel, virtiofs,
#     ivshmem or audio0 key, a serial is a socket, onboot is 0;
#  5. with a target each netN it has keeps its MAC and smbios1 keeps its uuid
#     (a target that Proxmox VE would not write, with a key twice or a value
#     its parser refuses, is skipped); without a target the MAC of each netN
#     changes.
#
# Prints each violation and exits with 1 when there is any.
use strict;
use warnings;

use JSON::PP;

my $json = JSON::PP->new->allow_nonref;

my $path = shift @ARGV;
die "usage: $0 corpus.jsonl\n" if !defined($path) || @ARGV;

require PVE::QemuServer;
require PVE::QemuConfig;

sub parse_conf {
    my ($vmid, $raw, $warnings) = @_;
    local $SIG{__WARN__} = sub { push @$warnings, $_[0] if $warnings };
    my $file = "/qemu-server/$vmid.conf";
    if (my $parse = PVE::QemuServer->can('parse_vm_config')) {
        return $parse->($file, $raw);
    }
    return PVE::QemuConfig->parse_config($file, $raw);
}

# restore_update_config_line returns the text to write. Older and newer
# qemu-server differ (research R10): 9.2.24 takes ($cookie, $map, $line,
# $unique), the sources of a later version take ($cookie, $vmid, $map, $line,
# $unique). A probe picks the one that returns the line itself and dies when
# neither does, so that a third form is loud instead of silent.
my $update_args;

sub update_line {
    my ($cookie, $vmid, $map, $line, $unique) = @_;
    my $sub = PVE::QemuServer->can('restore_update_config_line')
        or die "PVE::QemuServer has no restore_update_config_line\n";
    return $sub->($cookie, $map, $line, $unique) if $update_args == 4;
    return $sub->($cookie, $vmid, $map, $line, $unique);
}

{
    my @tried;
    for my $n (4, 5) {
        $update_args = $n;
        my $probe = eval { update_line({}, 999, {}, "cores: 1\n", 1) };
        if (defined($probe) && !ref($probe) && $probe =~ /^cores: 1\s*$/) {
            @tried = ();
            last;
        }
        push @tried, "$n arguments: " . ($@ || 'got ' . (defined($probe) ? "'$probe'" : 'undef'));
        $update_args = 0;
    }
    die "restore_update_config_line has another signature or result than "
        . "(\$cookie, [\$vmid,] \$map, \$line, \$unique) returning the text; "
        . "adapt update_line in this script (research R10): @tried\n"
        if !$update_args;
}

# parse_net moved from PVE::QemuServer to PVE::QemuServer::Network.
sub parse_net {
    my ($value) = @_;
    my $sub = PVE::QemuServer::Network->can('parse_net') || PVE::QemuServer->can('parse_net')
        or die "no parse_net in PVE::QemuServer::Network or PVE::QemuServer\n";
    return $sub->($value);
}

my $odd_targets = 0;
my $storeid = qr/^[a-z][a-z0-9_.-]*[a-z0-9]$/i;
my @forbidden = qw(args hookscript cicustom ivshmem audio0);

sub drive_keys {
    my ($conf) = @_;
    return grep { /^(?:ide|sata|scsi|virtio)\d+$|^efidisk\d+$|^tpmstate\d+$/ } sort keys %$conf;
}

sub check_case {
    my ($case) = @_;
    my @bad;
    my $vmid = $case->{vmid};
    my $output = $case->{output};
    my $unique = defined($case->{target}) ? 0 : 1;

    # 1
    my @warnings;
    my $conf = eval { parse_conf($vmid, $output, \@warnings) };
    return ('the output does not parse: ' . ($@ || 'no configuration')) if !$conf;
    push @bad, "parse warning: $_" =~ s/\s+$//r for @warnings;
    push @bad, 'has snapshot sections' if %{ $conf->{snapshots} // {} };
    push @bad, 'has pending changes' if %{ $conf->{pending} // {} };

    # 2
    my (%map, $n);
    $n = 0;
    my @lines = split /^/, $output;
    for my $line (@lines) {
        next if $line !~ m/^\#qmdump\#map:(\S+):(\S+):(\S*):(\S*):$/;
        my ($virtdev, $device, $store, $format) = ($1, $2, $3, $4);
        push @bad, "map of $virtdev: storage $store is not a storage id" if $store !~ $storeid;
        $map{$virtdev} = "$store:vm-$vmid-disk-" . $n++;
    }
    my $cookie = {};
    my $restored_text = '';
    for my $line (@lines) {
        next if $line =~ m/^\#qmdump\#/;
        my $res = eval { update_line($cookie, $vmid, \%map, $line, $unique) };
        return (@bad, "restore_update_config_line died on $line: $@") if $@;
        $restored_text .= $res if defined($res);
    }
    my $restored = eval { parse_conf($vmid, $restored_text) };
    return (@bad, 'the restored text does not parse: ' . ($@ || 'no configuration'))
        if !$restored;

    # 3
    my %volumes = map { $_ => 1 } values %map;
    my %iso_ok = map { $_->{id} => 1 } grep { $_->{iso} } @{ $case->{storages} // [] };
    PVE::QemuConfig->foreach_volume(
        $restored,
        sub {
            my ($key, $drive) = @_;
            my $file = $drive->{file};
            if ($file =~ m!^/!) {
                push @bad, "$key is an absolute path: $file";
            } elsif ($volumes{$file} || $file eq 'none') {
                # a volume of the map
            } elsif ($file =~ m/^[^:\s]+:vm-$vmid-cloudinit$/) {
                # allocated by Proxmox VE
            } elsif ($file =~ m!^([^:\s]+):iso/[A-Za-z0-9._+-]{1,255}\.iso$!
                && ($case->{storages} ? $iso_ok{$1} : $1 =~ $storeid)) {
                # an ISO of a storage of the node
            } else {
                push @bad, "$key keeps a volume that is not from the map: $file";
            }
        },
    );
    push @bad, 'lodestore-unmapped- is left in the restored text'
        if $restored_text =~ /lodestore-unmapped-/;
    for my $slot (sort keys %map) {
        my $raw = $restored->{$slot};
        if (!defined($raw)) {
            push @bad, "$slot has no live line after the restore (commented out or skipped)";
            next;
        }
        my $drive = eval { PVE::QemuServer::parse_drive($slot, $raw) };
        push @bad, "$slot does not parse after the restore: $raw" if !$drive;
        push @bad, "$slot is $drive->{file}, the map says $map{$slot}"
            if $drive && $drive->{file} ne $map{$slot};
    }
    for my $key (drive_keys($conf)) {
        push @bad, "$key is a live line in the output but not in the map and not a cdrom"
            if !exists($map{$key}) && ($conf->{$key} // '') !~ m/media=cdrom/;
    }

    # 4
    for my $key (sort keys %$restored) {
        push @bad, "keeps $key" if grep { $_ eq $key } @forbidden;
        push @bad, "keeps $key" if $key =~ /^(?:hostpci|usb|parallel|virtiofs)\d+$/;
        push @bad, "keeps $key: $restored->{$key}"
            if $key =~ /^serial\d+$/ && $restored->{$key} ne 'socket';
    }
    push @bad, 'onboot is not 0' if ($restored->{onboot} // '') ne '0';

    # 5
    # Proxmox VE writes the configuration of the VM a restore replaces, so it
    # never holds a value its parser refuses or a key twice. A target of the
    # generator that does is not one the filter meets, and is not compared.
    my @target_warnings;
    my $target = defined($case->{target})
        ? eval { parse_conf($vmid, $case->{target}, \@target_warnings) } || {}
        : undef;
    my (%seen, $odd_target);
    for my $line (split /\n/, ($case->{target} // '')) {
        last if $line =~ /^\[/;
        $odd_target = 1 if $line =~ /^(\w+):/ && $seen{$1}++;
    }
    $odd_target = 1 if @target_warnings;
    if (defined($case->{target}) && $odd_target) {
        $odd_targets++;
    } elsif (defined($case->{target})) {
        for my $key (grep { /^net\d+$/ } sort keys %$restored) {
            next if !defined($target->{$key});
            my $mine = parse_net($restored->{$key});
            my $theirs = parse_net($target->{$key});
            push @bad, "$key has the MAC " . ($mine->{macaddr} // 'none') . ", the target has "
                . ($theirs->{macaddr} // 'none')
                if ($mine->{macaddr} // '') ne ($theirs->{macaddr} // '');
        }
        my $uuid = sub {
            my ($c) = @_;
            return undef if !defined($c->{smbios1});
            my $s = eval { PVE::QemuServer::parse_smbios1($c->{smbios1}) };
            return $s ? $s->{uuid} : undef;
        };
        if (defined($restored->{smbios1})) {
            my ($mine, $theirs) = ($uuid->($restored), $uuid->($target));
            $theirs = undef if defined($theirs) && $theirs !~ /^[0-9a-fA-F-]{36}$/;
            push @bad, 'smbios1 uuid is ' . ($mine // 'none') . ', the target has ' . ($theirs // 'none')
                if ($mine // '') ne ($theirs // '');
        }
    } else {
        for my $key (grep { /^net\d+$/ } sort keys %$restored) {
            my $before = $conf->{$key};
            next if !defined($before);
            my $was = parse_net($before);
            my $is = parse_net($restored->{$key});
            push @bad, "$key keeps the MAC $is->{macaddr} of the snapshot"
                if defined($was->{macaddr}) && ($is->{macaddr} // '') eq $was->{macaddr};
        }
    }
    return @bad;
}

open(my $fh, '<', $path) or die "$path: $!\n";
my ($count, $violations) = (0, 0);
while (my $line = <$fh>) {
    $count++;
    my $case = $json->decode($line);
    my @bad = check_case($case);
    next if !@bad;
    $violations += @bad;
    print "line $count: $_\n" for @bad;
    print "  input:  ", $json->encode($case->{input}), "\n";
    print "  output: ", $json->encode($case->{output}), "\n";
}
close($fh);
die "$path holds no configurations\n" if !$count;
print "checked $count configurations against PVE::QemuServer: $violations violations"
    . " ($odd_targets targets Proxmox VE would not write were not compared)\n";
exit($violations ? 1 : 0);
