#!/usr/bin/perl
# SPDX-License-Identifier: Apache-2.0
#
# Calls the Lodestore provider in the order `qm create --archive` does for a
# virtual machine, so the provider and the agent can be tested off a Proxmox VE
# node:
#
#   fake-qm.pl create {vmid} --archive {volid} [--unique 1|--force 1] --start 0
#       --onboot 0 [--allow-identity-mismatch 1]
#
# The scenario is a JSON file named by $ENV{LODESTORE_FAKE_QM} with the keys
# out_config (where the configuration PVE would write goes), out_argv (the
# arguments as received), out_calls (a JSON list of the provider calls in the
# order they were made, rewritten after each call: "mechanism", "vm_init" and
# the disks it answered, "config", "volume_init {device}", "volume_cleanup
# {device}", "vm_cleanup"), out_volumes (the path of each volume by device) and,
# optionally, fail_after_volume (a device: the copy of it fails) and
# pause_in_volume (seconds to wait while a volume is open). Run it with `perl -t`
# so the volume path is checked for taint as `qm` does.
#
# SIGTERM dies as the worker of PVE does, so a cancelled restore still cleans up.

use strict;
use warnings;

use JSON::PP;
use Scalar::Util ();

use PVE::BackupProvider::Plugin::Lodestore;

$SIG{TERM} = sub { die "received interrupt\n" };

my @args = @ARGV;
my $command = shift @args;
die "usage: fake-qm.pl create vmid --archive volid [options]\n" if ($command // '') ne 'create';
my $vmid = shift @args;
die "usage: fake-qm.pl create vmid --archive volid [options]\n"
    if !defined($vmid) || $vmid !~ /^\d+\z/;
my %opt;
while (my $name = shift @args) {
    die "unknown argument '$name'\n"
        if $name !~ /^--(archive|unique|force|start|onboot|allow-identity-mismatch)\z/;
    $opt{$1} = shift @args // die "missing value for $name\n";
}
my $volid = $opt{archive} // die "--archive is required\n";
my ($storeid, $volname) = $volid =~ /^([a-z][a-z0-9._-]*):(.+)\z/
    or die "'$volid' is not a volume id\n";

my $scenario_file = $ENV{LODESTORE_FAKE_QM} // die "LODESTORE_FAKE_QM is not set\n";
open(my $fh, '<', $scenario_file) or die "cannot read $scenario_file: $!\n";
my $scenario = JSON::PP->new->utf8->decode(do { local $/; <$fh> });
close($fh);

my $codec = JSON::PP->new->utf8;

sub write_file {
    my ($path, $bytes) = @_;
    ($path) = $path =~ m{^(.*)\z}s;
    open(my $out, '>:raw', "$path.tmp") or die "cannot write $path: $!\n";
    print {$out} $bytes;
    close($out) or die "cannot write $path: $!\n";
    rename("$path.tmp", $path) or die "cannot write $path: $!\n";
}

write_file($scenario->{out_argv}, $codec->encode(\@ARGV)) if $scenario->{out_argv};

my @calls;
sub note {
    push @calls, join(' ', @_);
    write_file($scenario->{out_calls}, $codec->encode(\@calls)) if $scenario->{out_calls};
}

my %volumes;
sub note_volume {
    my ($device, $path) = @_;
    $volumes{$device} = $path;
    write_file($scenario->{out_volumes}, $codec->encode(\%volumes)) if $scenario->{out_volumes};
}

my $provider = PVE::BackupProvider::Plugin::Lodestore->new(
    'PVE::Storage::Custom::LodestorePlugin', {}, $storeid, undef);

my $ok = eval {
    my ($mechanism, $type) = $provider->restore_get_mechanism($volname);
    note('mechanism');
    die "mechanism '$mechanism' requested by backup provider is not supported for VMs\n"
        if $mechanism ne 'qemu-img' || $type ne 'qemu';

    my $disks = $provider->restore_vm_init($volname);
    note('vm_init', sort keys %$disks);

    my $first = $provider->archive_get_guest_config($volname);
    note('config');
    my $second = $provider->archive_get_guest_config($volname);
    note('config');
    die "backup changed during the restore\n" if $first ne $second;

    my @config = split(/\n/, $second);
    my @devices;
    for my $line (@config) {
        next if $line !~ /^#qmdump#map:([^:]*):([^:]*):([^:]*):([^:]*):\z/;
        my ($devname) = $2;
        die "device '$devname' is not one of the disks the provider reported\n"
            if !exists($disks->{$devname});
        push @devices, $devname;
    }

    for my $devname (@devices) {
        my $info = $provider->restore_vm_volume_init($volname, $devname, {});
        note('volume_init', $devname);
        my $path = $info->{'qemu-img-path'};
        die "Insecure dependency: the volume path is tainted\n"
            if ${^TAINT} && Scalar::Util::tainted($path);
        note_volume($devname, $path);
        my $copied = eval {
            sleep($scenario->{pause_in_volume}) if $scenario->{pause_in_volume};
            die "the copy of $devname failed\n"
                if defined($scenario->{fail_after_volume}) && $scenario->{fail_after_volume} eq $devname;
            1;
        };
        my $error = $@;
        eval { $provider->restore_vm_volume_cleanup($volname, $devname, {}) };
        note('volume_cleanup', $devname);
        die $error if !$copied;
    }

    my @kept = grep { !/^#qmdump#/ && !/^onboot:/ } @config;
    push @kept, "onboot: $opt{onboot}" if defined($opt{onboot});
    write_file($scenario->{out_config}, join("\n", @kept) . "\n") if $scenario->{out_config};
    1;
};
my $error = $@;
eval { $provider->restore_vm_cleanup($volname, {}) };
note('vm_cleanup');
if (!$ok) {
    print STDERR "ERROR: unable to restore VM $vmid - $error";
    exit 255;
}
exit 0;
