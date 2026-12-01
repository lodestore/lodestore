import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { HttpResponse, http } from "msw";
import { describe, expect, it } from "vitest";
import type {
	DroppedKey,
	GuestRestoreBody,
	GuestTargets,
	RestoreSnapshot,
	VmConfigPreview,
	VmFacts,
} from "@/api/gen/model";
import { apiError, renderApp, useSignedIn } from "@/test/app";
import { guestTargets, NODE_1 } from "@/test/container";
import { server } from "@/test/server";
import {
	mockVm,
	unreliable,
	VM_HOST,
	VM_SNAP,
	vmDisk,
	vmFacts,
	vmSnapshot,
} from "@/test/vm";

const PAGE = `/restore?host=${VM_HOST}&snapshot=${VM_SNAP}`;

const targets = (storages = guestTargets().storages): GuestTargets => {
	const base = guestTargets();
	return {
		...base,
		nodes: base.nodes.map((n) => ({ ...n, next_vmid: 112 })),
		snapshot_guest: { vmid: 104, name: "web", uid: null },
		storages,
	};
};

const preview = (dropped: DroppedKey[] = []): VmConfigPreview => ({
	bridges_checked: true,
	dropped,
	kept_count: 12,
	name: "web",
	network: [],
	new_mac_nets: ["net0"],
	vmid: 104,
});

async function open(
	options: {
		facts?: VmFacts;
		snapshot?: RestoreSnapshot;
		targets?: GuestTargets;
		dropped?: DroppedKey[];
		post?: (body: GuestRestoreBody) => Response | undefined;
	} = {},
) {
	mockVm([options.snapshot ?? vmSnapshot(VM_SNAP, 27)], {
		[VM_SNAP]: options.facts ?? vmFacts(),
	});
	const posts: GuestRestoreBody[] = [];
	server.use(
		http.get("/api/v1/restore/guest-targets", () =>
			HttpResponse.json(options.targets ?? targets()),
		),
		http.get("/api/v1/restore/snapshots/:id/vm-config", () =>
			HttpResponse.json(preview(options.dropped)),
		),
		http.post("/api/v1/restores/guest", async ({ request }) => {
			const body = (await request.json()) as GuestRestoreBody;
			posts.push(body);
			return (
				options.post?.(body) ??
				HttpResponse.json({ job_id: "job-1" }, { status: 201 })
			);
		}),
		http.get("/api/v1/jobs/:id", () =>
			apiError(404, "not_found", "no such job"),
		),
	);
	useSignedIn();
	const app = renderApp(PAGE);
	const user = userEvent.setup();
	const button = await screen.findByRole("button", { name: "Restore VM" });
	await user.click(button);
	const dialog = await screen.findByRole("dialog");
	return { posts, app, user, dialog, button };
}

async function pick(
	user: ReturnType<typeof userEvent.setup>,
	dialog: HTMLElement,
	combobox: string,
	option: string,
) {
	await user.click(within(dialog).getByRole("combobox", { name: combobox }));
	await user.click(await screen.findByRole("option", { name: option }));
}

const efi = () => vmDisk("efidisk0", { size_bytes: 4 * 1024 ** 2 });

const START = "Restore as VM 112";

describe("VM restore dialog", { timeout: 30_000 }, () => {
	it("vm restore: new VM with Original storage", async () => {
		const { posts, app, user, dialog } = await open({
			facts: vmFacts({ disks: [vmDisk("scsi0"), efi()] }),
		});
		const view = within(dialog);

		expect(
			view.getByRole("heading", { name: "Restore VM 104 · web" }),
		).toBeVisible();
		expect(view.getByRole("combobox", { name: "Storage" })).toHaveTextContent(
			"Original",
		);
		expect(
			view.queryByRole("combobox", { name: /For disks not on/ }),
		).toBeNull();
		expect(await view.findByText("scsi0 64 GiB")).toBeVisible();
		expect(
			view.getByText("Stays stopped and won't start on boot"),
		).toBeVisible();
		expect(view.getByText("Gets new MAC addresses")).toBeVisible();
		expect(view.queryByText(/Not on pve-01/)).toBeNull();

		await user.click(view.getByRole("button", { name: START }));
		await waitFor(() =>
			expect(app.router.state.location.pathname).toBe("/jobs/job-1"),
		);
		expect(posts).toEqual([
			{
				snapshot_id: VM_SNAP,
				target_host_id: NODE_1,
				vmid: 112,
				fallback_storage: "local-lvm",
				accept_unverified: false,
			},
		]);
	});

	it("a disk whose storage is not on the node goes to the fallback storage, only that disk", async () => {
		const { posts, user, dialog } = await open({
			facts: vmFacts({
				disks: [vmDisk("scsi0"), vmDisk("efidisk0", { storage: "local" })],
			}),
		});
		const view = within(dialog);
		const fallback = await view.findByRole("combobox", {
			name: "For disks not on pve-01",
		});
		expect(fallback).toHaveTextContent("local-lvm");
		const row = (name: string) =>
			view
				.getAllByRole("listitem")
				.find((r) => r.textContent?.startsWith(name)) as HTMLElement;
		expect(row("scsi0")).toHaveTextContent("local-lvm");
		expect(row("scsi0")).not.toHaveTextContent("Not on pve-01");
		expect(row("efidisk0")).toHaveTextContent("Not on pve-01");

		await pick(user, dialog, "For disks not on pve-01", "local-zfs");
		expect(row("scsi0")).toHaveTextContent("local-lvm");
		expect(row("efidisk0")).toHaveTextContent("local-zfs");
		await user.click(view.getByRole("button", { name: START }));
		await waitFor(() => expect(posts).toHaveLength(1));
		expect(posts[0]).toMatchObject({ fallback_storage: "local-zfs" });
		expect(posts[0]).not.toHaveProperty("storage");
	});

	it("one chosen storage takes every disk and drops the fallback", async () => {
		const { posts, user, dialog } = await open({
			facts: vmFacts({
				disks: [vmDisk("scsi0"), vmDisk("efidisk0", { storage: "local" })],
			}),
		});
		const view = within(dialog);
		await view.findByRole("combobox", { name: "For disks not on pve-01" });
		await pick(user, dialog, "Storage", "local-zfs");
		expect(
			view.queryByRole("combobox", { name: /For disks not on/ }),
		).toBeNull();
		for (const row of view.getAllByRole("listitem").slice(0, 2)) {
			expect(row).toHaveTextContent("local-zfs");
		}
		expect(view.queryByText("Not on pve-01")).toBeNull();
		await user.click(view.getByRole("button", { name: START }));
		await waitFor(() => expect(posts).toHaveLength(1));
		expect(posts[0]).toMatchObject({ storage: "local-zfs" });
		expect(posts[0]).not.toHaveProperty("fallback_storage");
	});

	it("efidisk0 and tpmstate0 on one storage share a row", async () => {
		const { dialog } = await open({
			facts: vmFacts({
				disks: [vmDisk("scsi0"), efi(), vmDisk("tpmstate0")],
			}),
		});
		expect(
			await within(dialog).findByText("efidisk0, tpmstate0"),
		).toBeVisible();
	});

	it("no storage with images on the node is an error and the button stays off", async () => {
		const { dialog } = await open({
			targets: targets({ [NODE_1]: [] }),
		});
		const view = within(dialog);
		expect(
			await view.findByText("No storage on pve-01 can hold VM disks"),
		).toBeVisible();
		expect(view.getByRole("button", { name: START })).toBeDisabled();
	});

	it("names the keys that are not restored with the reasons of a VM", async () => {
		const keys: [string, string, string][] = [
			["args", "args", "Raw QEMU arguments run as root on the node"],
			["hostpci0", "hostpci", "Passes a device of the node into the VM"],
			["usb0", "usb", "Passes a USB device of the node"],
			["hookscript", "hookscript", "Runs a script as root on the node"],
			["cicustom", "snippet", "Reads a file of the node into the VM"],
		];
		const { dialog } = await open({
			dropped: keys.map(([key, reason]) => ({ key, value: "x", reason })),
		});
		const view = within(dialog);
		expect(
			await view.findByText("5 config keys won't be restored"),
		).toBeVisible();
		for (const [, , text] of keys) {
			expect(view.getByText(text)).toBeVisible();
		}
	});

	it("an Unreliable snapshot warns first, keeps the button on and asks nothing more", async () => {
		const { dialog, button } = await open({
			snapshot: vmSnapshot(VM_SNAP, 27, { unreliable: true }),
			facts: vmFacts({ unreliable: unreliable() }),
		});
		const view = within(dialog);
		expect(
			await view.findByText("This snapshot is marked Unreliable"),
		).toBeVisible();
		expect(view.getByText(/scsi0 may be missing writes\./)).toBeVisible();
		expect(view.queryByRole("checkbox")).toBeNull();
		await view.findByText("scsi0 64 GiB");
		expect(view.getByRole("button", { name: START })).toBeEnabled();
		expect(button).toHaveClass("border-input");
	});

	it("an unsigned snapshot needs the checkbox and is sent as accepted", async () => {
		const { posts, user, dialog } = await open({
			snapshot: vmSnapshot(VM_SNAP, 27, { verified_by: null }),
		});
		const view = within(dialog);
		await view.findByText("scsi0 64 GiB");
		const start = view.getByRole("button", { name: START });
		expect(start).toBeDisabled();
		await user.click(
			view.getByRole("checkbox", {
				name: "Restore this unsigned snapshot as a new VM",
			}),
		);
		expect(start).toBeEnabled();
		await user.click(start);
		await waitFor(() => expect(posts).toHaveLength(1));
		expect(posts[0]).toMatchObject({ accept_unverified: true });
	});

	it.each([
		"restore_storage_invalid",
		"restore_agent_outdated",
		"restore_vmid_taken",
		"guest_plugin_missing",
	])("shows the answer of the server for %s", async (code) => {
		const { user, dialog } = await open({
			post: () => apiError(409, code, `server says ${code}`),
		});
		const view = within(dialog);
		await view.findByText("scsi0 64 GiB");
		await user.click(view.getByRole("button", { name: START }));
		if (code === "restore_vmid_taken") {
			expect(await view.findByText(/VMID 112 is taken/)).toBeVisible();
		} else {
			expect(
				await view.findByText(new RegExp(`server says ${code}`, "i")),
			).toBeVisible();
		}
	});

	it("the focus returns to the button when the dialog closes", async () => {
		const { user, dialog, button } = await open();
		await user.click(within(dialog).getByRole("button", { name: "Cancel" }));
		await waitFor(() => expect(button).toHaveFocus());
	});
});
