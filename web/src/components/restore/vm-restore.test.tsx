import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { HttpResponse, http } from "msw";
import { describe, expect, it } from "vitest";
import type {
	DroppedKey,
	GuestRestoreBody,
	GuestTargets,
	ReplaceTarget,
	RestoreSnapshot,
	VmConfigPreview,
	VmFacts,
} from "@/api/gen/model";
import {
	apiError,
	auditRefusal,
	NOT_RECORDED,
	renderApp,
	useSignedIn,
} from "@/test/app";
import { guestTargets, NODE_1, NODE_2 } from "@/test/container";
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
		stepUp?: boolean;
		role?: "admin" | "operator";
	} = {},
) {
	mockVm([options.snapshot ?? vmSnapshot(VM_SNAP, 27)], {
		[VM_SNAP]: options.facts ?? vmFacts(),
	});
	const posts: GuestRestoreBody[] = [];
	let steppedUp = false;
	server.use(
		http.post("/api/v1/auth/step-up", () => {
			steppedUp = true;
			return new HttpResponse(null, { status: 204 });
		}),
		http.get("/api/v1/restore/guest-targets", () =>
			HttpResponse.json(options.targets ?? targets()),
		),
		http.get("/api/v1/restore/snapshots/:id/vm-config", () =>
			HttpResponse.json(preview(options.dropped)),
		),
		http.post("/api/v1/restores/guest", async ({ request }) => {
			const body = (await request.json()) as GuestRestoreBody;
			if (options.stepUp && !steppedUp) {
				return apiError(403, "step_up_required", "password required");
			}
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
	useSignedIn({ role: options.role });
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
		expect(await view.findByText("scsi0 64 GiB")).toBeVisible();
		expect(view.queryByText("Not on pve-01")).toBeNull();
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

	describe("replace", () => {
		const GIB = 1024 ** 3;
		const vol = (key: string, size: number, over = {}) => ({
			key,
			value: `local-lvm:vm-x-${key},size=${size}G`,
			size_bytes: size * GIB,
			destroyed_without_copy: false,
			kept_unused: false,
			...over,
		});
		const vmTarget = (
			vmid: number,
			name: string,
			over: Partial<ReplaceTarget> = {},
		): ReplaceTarget => ({
			ha_managed: false,
			has_snapshots: false,
			host_id: NODE_1,
			name,
			node: "pve-01",
			other_guest: false,
			pve_uid: "uid-104",
			running: false,
			vmid,
			volumes: [vol("scsi0", 64)],
			volumes_truncated: false,
			...over,
		});
		const withReplace = (
			replace: ReplaceTarget[],
			storages = targets().storages,
			allowed = true,
		): GuestTargets => {
			const base = targets(storages);
			return {
				...base,
				nodes: base.nodes.map((n) => ({ ...n, in_place_allowed: allowed })),
				replace,
				snapshot_guest: { vmid: 104, name: "web", uid: "uid-104" },
			};
		};
		const radio = (dialog: HTMLElement) =>
			within(dialog).getByRole("radio", { name: "Replace an existing VM" });
		const lvmZfs = [
			{ id: "local-lvm", shared: false, type: "lvmthin" },
			{ id: "local-zfs", shared: false, type: "zfspool" },
		];
		const lvmCeph = [
			{ id: "local-lvm", shared: false, type: "lvmthin" },
			{ id: "ceph-vm", shared: true, type: "rbd" },
		];
		const onPve02 = (vmid: number, name: string) =>
			vmTarget(vmid, name, { host_id: NODE_2, node: "pve-02" });
		const row = (view: ReturnType<typeof within>, name: string) =>
			view
				.getAllByRole("listitem")
				.find((r: HTMLElement) =>
					r.textContent?.startsWith(name),
				) as HTMLElement;
		const stepUpWith = async (user: ReturnType<typeof userEvent.setup>) => {
			const stepUp = await screen.findByRole("dialog", {
				name: "Confirm your password",
			});
			await user.type(
				within(stepUp).getByLabelText("Password"),
				"hunter2hunter2",
			);
			await user.click(within(stepUp).getByRole("button", { name: "Confirm" }));
		};

		it("vm restore: replace with checkbox and step-up", async () => {
			const { posts, app, user, dialog } = await open({
				targets: withReplace([
					vmTarget(300, "batch", { running: true }),
					vmTarget(301, "ha-web", { ha_managed: true }),
					vmTarget(302, "snap", { has_snapshots: true }),
					vmTarget(303, "db", {
						volumes: [
							vol("scsi0", 64),
							vol("scsi1", 200, { kept_unused: true }),
						],
					}),
				]),
				stepUp: true,
			});
			const view = within(dialog);
			await user.click(radio(dialog));

			await user.click(view.getByRole("combobox", { name: "VM" }));
			for (const name of [
				"VM 300 · batch on pve-01 · running",
				"VM 301 · ha-web on pve-01 · managed by HA",
				"VM 302 · snap on pve-01 · has Proxmox snapshots",
			]) {
				expect(await screen.findByRole("option", { name })).toHaveAttribute(
					"aria-disabled",
					"true",
				);
			}
			await user.click(
				screen.getByRole("option", { name: "VM 303 · db on pve-01 · stopped" }),
			);

			expect(view.getByRole("combobox", { name: "Storage" })).toHaveTextContent(
				"Original",
			);
			expect(
				view.queryByRole("combobox", { name: /For disks not on/ }),
			).toBeNull();
			expect(await view.findByText("scsi0 64 GiB")).toBeVisible();
			expect(
				view.getByText(
					"All disks of VM 303 · db are replaced with the snapshot",
				),
			).toBeVisible();
			expect(
				view.getByText(
					"VMID 303 and the MAC addresses of its interfaces stay; an interface it lacks gets a new one.",
				),
			).toBeVisible();
			const unused = view.getByText(
				(_, el) =>
					el?.tagName === "P" &&
					el.textContent ===
						"scsi1 (not in the snapshot, 200 GiB) stays attached as an unused disk.",
			);
			expect(unused).toBeVisible();
			expect(within(unused).getByText("scsi1")).toHaveClass("font-mono");
			expect(
				view.getByText("If the restore fails, the replaced disks are lost."),
			).toBeVisible();

			const replace = view.getByRole("button", { name: "Replace VM 303" });
			expect(replace).toBeDisabled();
			await user.click(
				view.getByRole("checkbox", { name: "Replace VM 303 · db on pve-01" }),
			);
			expect(replace).toBeEnabled();
			await user.click(replace);
			await stepUpWith(user);
			await waitFor(() =>
				expect(app.router.state.location.pathname).toBe("/jobs/job-1"),
			);
			expect(posts).toEqual([
				{
					snapshot_id: VM_SNAP,
					target_host_id: NODE_1,
					replace_vmid: 303,
					fallback_storage: "local-lvm",
					confirm_other_guest: false,
				},
			]);
			expect(posts[0]).not.toHaveProperty("storage");
			expect(posts[0]).not.toHaveProperty("vmid");
		});

		it("vm restore: replace uses the storage of the node of the target VM", async () => {
			const { posts, app, user, dialog } = await open({
				facts: vmFacts({
					disks: [
						vmDisk("scsi0"),
						vmDisk("efidisk0", { storage: "local-zfs" }),
					],
				}),
				targets: withReplace([onPve02(304, "app")], {
					[NODE_1]: lvmZfs,
					[NODE_2]: lvmCeph,
				}),
			});
			const view = within(dialog);
			expect(
				view.queryByRole("combobox", { name: /For disks not on/ }),
			).toBeNull();
			await user.click(radio(dialog));
			await user.click(view.getByRole("combobox", { name: "VM" }));
			await user.click(
				await screen.findByRole("option", {
					name: "VM 304 · app on pve-02 · stopped",
				}),
			);

			const fallback = await view.findByRole("combobox", {
				name: "For disks not on pve-02",
			});
			expect(fallback).toHaveTextContent("local-lvm");
			await pick(user, dialog, "For disks not on pve-02", "ceph-vm");
			expect(row(view, "scsi0")).toHaveTextContent("local-lvm");
			expect(row(view, "scsi0")).not.toHaveTextContent("Not on pve-02");
			expect(row(view, "efidisk0")).toHaveTextContent("ceph-vm");
			expect(row(view, "efidisk0")).toHaveTextContent("Not on pve-02");

			await user.click(
				view.getByRole("checkbox", { name: "Replace VM 304 · app on pve-02" }),
			);
			await user.click(view.getByRole("button", { name: "Replace VM 304" }));
			await waitFor(() =>
				expect(app.router.state.location.pathname).toBe("/jobs/job-1"),
			);
			expect(posts).toEqual([
				{
					snapshot_id: VM_SNAP,
					target_host_id: NODE_2,
					replace_vmid: 304,
					fallback_storage: "ceph-vm",
					confirm_other_guest: false,
				},
			]);
			expect(posts[0]).not.toHaveProperty("storage");
		});

		it("one storage chosen for a replace drops the fallback and is sent as storage", async () => {
			const { posts, user, dialog } = await open({
				facts: vmFacts({
					disks: [vmDisk("scsi0"), vmDisk("efidisk0", { storage: "local" })],
				}),
				targets: withReplace([onPve02(304, "app")], {
					[NODE_1]: lvmZfs,
					[NODE_2]: lvmCeph,
				}),
			});
			const view = within(dialog);
			await user.click(radio(dialog));
			await view.findByRole("combobox", { name: "For disks not on pve-02" });
			await pick(user, dialog, "Storage", "ceph-vm");
			expect(
				view.queryByRole("combobox", { name: /For disks not on/ }),
			).toBeNull();
			await user.click(
				view.getByRole("checkbox", { name: "Replace VM 304 · app on pve-02" }),
			);
			await user.click(view.getByRole("button", { name: "Replace VM 304" }));
			await waitFor(() => expect(posts).toHaveLength(1));
			expect(posts[0]).toMatchObject({ replace_vmid: 304, storage: "ceph-vm" });
			expect(posts[0]).not.toHaveProperty("fallback_storage");
		});

		it("a target node without storage for VM disks cannot be replaced", async () => {
			const { posts, user, dialog } = await open({
				targets: withReplace([
					vmTarget(305, "cache", { host_id: "h-pve-03", node: "pve-03" }),
				]),
			});
			const view = within(dialog);
			await user.click(radio(dialog));
			expect(
				await view.findByText("No storage on pve-03 can hold VM disks"),
			).toBeVisible();
			await user.click(
				view.getByRole("checkbox", {
					name: "Replace VM 305 · cache on pve-03",
				}),
			);
			const replace = view.getByRole("button", { name: "Replace VM 305" });
			expect(replace).toBeDisabled();
			await user.click(replace);
			expect(posts).toHaveLength(0);
		});

		it("replace is off when no node allows it, and says how to turn it on", async () => {
			const { dialog } = await open({
				targets: withReplace([vmTarget(303, "db")], undefined, false),
			});
			expect(radio(dialog)).toBeDisabled();
			expect(radio(dialog)).toHaveAccessibleDescription(
				"Replacing is turned off on pve-01. To allow it, run lodestore-agent pve install --allow-guest-in-place on the node.",
			);
		});

		it("an unsigned snapshot cannot replace", async () => {
			const { dialog } = await open({
				snapshot: vmSnapshot(VM_SNAP, 27, { verified_by: null }),
				targets: withReplace([vmTarget(303, "db")]),
			});
			expect(radio(dialog)).toBeDisabled();
			expect(radio(dialog)).toHaveAccessibleDescription(
				"An unsigned snapshot cannot replace an existing VM.",
			);
		});

		it("an Unreliable signed snapshot can replace and warns first", async () => {
			const { user, dialog } = await open({
				snapshot: vmSnapshot(VM_SNAP, 27, { unreliable: true }),
				facts: vmFacts({ unreliable: unreliable() }),
				targets: withReplace([vmTarget(303, "db")]),
			});
			const view = within(dialog);
			expect(radio(dialog)).toBeEnabled();
			await user.click(radio(dialog));
			expect(
				await view.findByText("This snapshot is marked Unreliable"),
			).toBeVisible();
			expect(
				view.getByRole("button", { name: "Replace VM 303" }),
			).toBeDisabled();
		});

		it.each([
			["restore_storage_invalid", /server says restore_storage_invalid/i],
			["guest_ha_managed", /server says guest_ha_managed/i],
			["guest_running", /server says guest_running/i],
			["guest_target_has_snapshots", /server says guest_target_has_snapshots/i],
			["guest_target_template", /server says guest_target_template/i],
			["guest_in_place_disabled", /server says guest_in_place_disabled/i],
			[
				"restore_unverified_in_place",
				/server says restore_unverified_in_place/i,
			],
			["guest_target_unverifiable", /VM 303 has too many disks to check/],
			["guest_facts_stale", /hasn't reported its VMs recently/],
		])("shows the refusal %s and resets the checkbox", async (code, text) => {
			const { user, dialog } = await open({
				targets: withReplace([vmTarget(303, "db")]),
				post: () => apiError(409, code, `server says ${code}`),
			});
			const view = within(dialog);
			await user.click(radio(dialog));
			await view.findByText("scsi0 64 GiB");
			const confirm = view.getByRole("checkbox", {
				name: "Replace VM 303 · db on pve-01",
			});
			await user.click(confirm);
			await user.click(view.getByRole("button", { name: "Replace VM 303" }));
			expect(await view.findByText(text)).toBeVisible();
			expect(confirm).not.toBeChecked();
			expect(
				view.getByRole("button", { name: "Replace VM 303" }),
			).toBeDisabled();
		});
	});
});

describe("VM restore dialog for an operator", { timeout: 30_000 }, () => {
	it("restores as a new VM and never replaces one", async () => {
		const { posts, user, dialog } = await open({ role: "operator" });
		const view = within(dialog);
		const replace = await view.findByRole("radio", {
			name: "Replace an existing VM",
		});
		expect(replace).toBeDisabled();
		expect(replace).toHaveAccessibleDescription(
			"Your role can't overwrite live data.",
		);

		await view.findByText("scsi0 64 GiB");
		await user.click(view.getByRole("button", { name: START }));
		await waitFor(() =>
			expect(posts).toStrictEqual([
				{
					snapshot_id: VM_SNAP,
					target_host_id: NODE_1,
					vmid: 112,
					fallback_storage: "local-lvm",
					accept_unverified: false,
				},
			]),
		);
	});
});

describe("VM restore: an audit refusal", { timeout: 30_000 }, () => {
	it("is shown in the dialog", async () => {
		const { user, dialog } = await open({
			post: () => auditRefusal("restore.start"),
		});
		const view = within(dialog);
		await view.findByText("scsi0 64 GiB");
		await user.click(view.getByRole("button", { name: START }));

		expect(await view.findByText("Restore not started")).toBeInTheDocument();
		expect(view.getByText(NOT_RECORDED)).toBeInTheDocument();
	});
});
