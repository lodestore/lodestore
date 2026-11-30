import { HttpResponse, http } from "msw";
import type {
	RestoreSnapshot,
	VmDiskFacts,
	VmFacts,
	VmUnreliable,
} from "@/api/gen/model";
import { apiError } from "@/test/app";
import { CT_HOST, restoreHost } from "@/test/container";
import { server } from "@/test/server";

export const VM_HOST = CT_HOST;
export const vmId = (letter: string) => letter.repeat(64);
export const VM_SNAP = vmId("a");

const day = (d: number) => Date.UTC(2026, 10, d, 12, 0);

export const vmSnapshot = (
	id: string,
	d: number,
	over: Partial<RestoreSnapshot> = {},
): RestoreSnapshot => ({
	id,
	hostname: "pve-01",
	host_key: VM_HOST,
	repository_id: "repo-1",
	time: day(d),
	incomplete: false,
	paths: [],
	policy_name: "proxmox-nightly",
	policy_deleted: false,
	unreliable: false,
	received_at: day(d) + 60_000,
	verified_by: "server",
	source_type: "proxmox-vm",
	source_label: "VM 104 · web",
	tags: [],
	warnings_total: 0,
	errors_total: 0,
	stats: {
		bytes_total: 564 * 1024 ** 3,
		bytes_added: 1024,
		bytes_read: 4 * 1024 ** 3,
		dirs: 0,
		files_new: 0,
		files_changed: 0,
		files_unchanged: 0,
	},
	...over,
});

export const vmDisk = (
	name: string,
	over: Partial<VmDiskFacts> = {},
): VmDiskFacts => ({
	name,
	mode: "incremental",
	size_bytes: 64 * 1024 ** 3,
	storage: "local-lvm",
	bytes_read: 3 * 1024 ** 3,
	bytes_new: 1024 ** 3,
	unreliable: false,
	...over,
});

export const vmFacts = (over: Partial<VmFacts> = {}): VmFacts => ({
	hostname: "pve-01",
	vmid: 104,
	name: "web",
	mode: "snapshot",
	fs_freeze: "frozen",
	role: "backup",
	recorded: true,
	read_bytes: 4 * 1024 ** 3,
	size_bytes: 564 * 1024 ** 3,
	disks: [vmDisk("scsi0")],
	...over,
});

export const unreliable = (over: Partial<VmUnreliable> = {}): VmUnreliable => ({
	disk: "scsi0",
	found_at: day(27),
	from_id: vmId("e"),
	from_time: day(23),
	marked: 3,
	safe: [
		{ id: vmId("e"), time: day(23) },
		{ id: vmId("f"), time: day(27) },
	],
	...over,
});

export type VmMock = { facts: string[] };

/** What the server answers for a list of VM snapshots; the first one is shown. */
export function mockVm(
	snapshots: RestoreSnapshot[],
	facts: Record<string, VmFacts | number> = {},
): VmMock {
	const mock: VmMock = { facts: [] };
	server.use(
		http.get("/api/v1/restore/hosts", () => HttpResponse.json([restoreHost])),
		http.get("/api/v1/restore/snapshots", () =>
			HttpResponse.json({
				items: snapshots,
				total: snapshots.length,
				next: null,
				latest_verified_id: snapshots[0]?.id ?? null,
			}),
		),
		http.get("/api/v1/snapshots/:id", ({ params }) => {
			const found = snapshots.find((s) => s.id === params.id);
			return found
				? HttpResponse.json(found)
				: apiError(404, "not_found", "no such snapshot");
		}),
		http.get("/api/v1/restore/snapshots/:id/vm", ({ params }) => {
			const id = String(params.id);
			mock.facts.push(id);
			const answer = facts[id] ?? vmFacts();
			return typeof answer === "number"
				? apiError(answer, "unavailable", "down")
				: HttpResponse.json(answer);
		}),
	);
	return mock;
}
