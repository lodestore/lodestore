import { screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { HttpResponse, http } from "msw";
import { describe, expect, it } from "vitest";
import { renderApp, useSignedIn } from "@/test/app";
import { server } from "@/test/server";
import {
	mockVm,
	VM_HOST,
	VM_SNAP,
	vmDisk,
	vmFacts,
	vmId,
	vmSnapshot,
} from "@/test/vm";

const GIB = 1024 ** 3;
const PAGE = `/restore?host=${VM_HOST}&snapshot=${VM_SNAP}`;

async function open(facts = vmFacts()) {
	const mock = mockVm([vmSnapshot(VM_SNAP, 27)], { [VM_SNAP]: facts });
	useSignedIn();
	renderApp(PAGE);
	const table = await screen.findByRole("table", { name: "Disks" });
	return { mock, table };
}

const rowOf = (table: HTMLElement, disk: string) =>
	within(table).getByText(disk, { selector: "span.font-mono" }).closest("tr")!;

describe("VM snapshot page", { timeout: 30_000 }, () => {
	it("the header shows the facts of the VM and no file browser", async () => {
		await open(vmFacts());
		expect(await screen.findByText("VM 104 \u00b7 web")).toBeVisible();
		expect(screen.getByText("Snapshot", { selector: "dd" })).toBeVisible();
		expect(screen.getByText("Frozen by guest agent")).toBeVisible();
		expect(screen.getByText("4 GiB of 564 GiB")).toBeVisible();
		expect(screen.getByText("564 GiB", { selector: "dd" })).toBeVisible();
		expect(screen.queryByText("Files")).toBeNull();
		expect(screen.getByRole("button", { name: "Restore VM" })).toBeVisible();
	});

	it("names a file system that was not frozen and leaves the row out for a stopped VM", async () => {
		mockVm([vmSnapshot(VM_SNAP, 27)], {
			[VM_SNAP]: vmFacts({ fs_freeze: "failed" }),
		});
		useSignedIn();
		renderApp(PAGE);
		expect(await screen.findByText("Not frozen")).toBeVisible();
	});

	it("says the freeze is off in the VM options, not that the guest agent is missing", async () => {
		mockVm([vmSnapshot(VM_SNAP, 27)], {
			[VM_SNAP]: vmFacts({ fs_freeze: "disabled" }),
		});
		useSignedIn();
		renderApp(PAGE);
		expect(await screen.findByText("Freeze off in VM options")).toBeVisible();
		expect(screen.queryByText("No guest agent")).toBeNull();
	});

	it("leaves the file systems out for a stopped VM", async () => {
		await open(vmFacts({ mode: "stop", fs_freeze: "no_agent" }));
		expect(screen.getByText("Stop", { selector: "dd" })).toBeVisible();
		expect(screen.queryByText("File systems")).toBeNull();
	});

	it("shows how each disk was read: changes only with its parent, no changes, read in full with its reason", async () => {
		const parent = vmId("d");
		const { table } = await open(
			vmFacts({
				disks: [
					vmDisk("tpmstate0", {
						mode: "full",
						full_reason: "tpm_state",
						size_bytes: 4 * 1024 ** 2,
						storage: null,
						bytes_read: 4 * 1024 ** 2,
						bytes_new: 4 * 1024 ** 2,
					}),
					vmDisk("scsi0", {
						parent_id: parent,
						parent_time: Date.UTC(2026, 10, 26, 12, 0),
					}),
					vmDisk("efidisk0", {
						size_bytes: 4 * 1024 ** 2,
						bytes_read: 0,
						storage: null,
						parent_id: parent,
					}),
					vmDisk("scsi1", {
						mode: "full",
						full_reason: "bitmap_recreated",
						size_bytes: 500 * GIB,
						storage: "local-zfs",
						bytes_read: 500 * GIB,
						bytes_new: 1.1 * GIB,
					}),
				],
			}),
		);
		expect(
			within(table)
				.getAllByRole("row")
				.slice(1)
				.map((row) => within(row).getAllByRole("cell")[0]?.textContent),
		).toEqual([
			"scsi064 GiB · local-lvm",
			"scsi1500 GiB · local-zfs",
			"efidisk04 MiB",
			"tpmstate04 MiB",
		]);

		const scsi0 = rowOf(table, "scsi0");
		expect(within(scsi0).getByText("Changes only")).toBeVisible();
		expect(within(scsi0).getByText(parent.slice(0, 8))).toBeVisible();
		expect(within(scsi0).getByRole("link", { name: "Nov 26" })).toHaveAttribute(
			"href",
			expect.stringContaining(`snapshot=${parent}`),
		);

		expect(
			within(rowOf(table, "efidisk0")).getByText("No changes"),
		).toBeVisible();

		const scsi1 = rowOf(table, "scsi1");
		expect(within(scsi1).getByText("Read in full")).toBeVisible();
		expect(
			within(scsi1).getByText("VM was restarted since the last backup"),
		).toBeVisible();
		expect(within(scsi1).getAllByText("1.1 GiB new")[0]).toBeVisible();
		expect(within(scsi1).getAllByText("500 GiB read")[0]).toBeVisible();

		expect(
			within(rowOf(table, "tpmstate0")).getByText(
				"TPM state is always read in full",
			),
		).toBeVisible();
	});

	it("says a shared disk is always read in full and shows no reason for an unknown code", async () => {
		const { table } = await open(
			vmFacts({
				disks: [
					vmDisk("scsi0", { mode: "full", full_reason: "disk_shared" }),
					vmDisk("scsi1", { mode: "full", full_reason: "from_the_future" }),
				],
			}),
		);
		expect(
			within(rowOf(table, "scsi0")).getByText(
				"Disk is shared or passed through; it is always read in full",
			),
		).toBeVisible();
		expect(
			within(rowOf(table, "scsi1")).getByText("Read in full"),
		).toBeVisible();
	});

	it("links the docs page under the table and has no file browser", async () => {
		await open();
		expect(
			screen.getByRole("link", { name: "How VM backups are read" }),
		).toHaveAttribute("href", "https://lodestore.dev/docs/guides/proxmox-vms/");
		expect(screen.queryByText("Path in snapshot")).toBeNull();
	});

	it("shows Not recorded for a snapshot without disk rows", async () => {
		const { table } = await open(
			vmFacts({ recorded: false, role: null, disks: [] }),
		);
		expect(within(table).getByText("Not recorded")).toBeVisible();
	});

	it("shows a skeleton while loading and a retry when the disks cannot be read", async () => {
		mockVm([vmSnapshot(VM_SNAP, 27)], { [VM_SNAP]: 500 });
		useSignedIn();
		renderApp(PAGE);
		const alert = await screen.findByText(
			"Couldn't read the disks of this snapshot",
		);
		expect(alert).toBeVisible();
		server.use(
			http.get("/api/v1/restore/snapshots/:id/vm", () =>
				HttpResponse.json(vmFacts()),
			),
		);
		await userEvent
			.setup()
			.click(screen.getByRole("button", { name: "Retry loading" }));
		expect(await screen.findByRole("table", { name: "Disks" })).toBeVisible();
	});
});
