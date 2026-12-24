import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { HttpResponse, http } from "msw";
import { describe, expect, it } from "vitest";
import type {
	BackupPolicy,
	PolicyDetail,
	Source,
	SourceAvailability,
	ValidateRequest,
	ValidateResponse,
} from "@/api/gen/model";
import {
	BLANK_SOURCE,
	draftFromPolicy,
	policyFromDraft,
	sourceFromDraft,
} from "@/components/policies/policy-form";
import { renderApp, useSignedIn } from "@/test/app";
import { server } from "@/test/server";

const available = (type: string): SourceAvailability => ({
	source_type: type,
	hosts_total: 1,
	hosts_with: 1,
	hosts_agent_outdated: 0,
});

const HINT =
	"The schedule sets when base backups run. WAL is archived continuously, whatever the schedule. All clusters found on matching hosts are included.";

function policyOf(source?: Source, retention = false): BackupPolicy {
	return {
		apiVersion: "lodestore.io/v1alpha2",
		kind: "BackupPolicy",
		metadata: { name: "pg" },
		spec: {
			repository: "main",
			selector: { matchLabels: {} },
			source,
			paths: [],
			exclude: [],
			...(retention ? { retention: { keepLast: 3 } } : {}),
		},
	};
}

function detailOf(policy: BackupPolicy): PolicyDetail {
	return {
		name: "pg",
		policy,
		yaml: "kind: BackupPolicy\n",
		revision: 1,
		created_at: 0,
		updated_at: 0,
		repository_id: "repo-1",
		repository_name: "main",
		matching: { hosts: [], other_repository: [] },
		warnings: [],
	};
}

function mockServer(
	answer: (body: ValidateRequest) => Partial<ValidateResponse> = () => ({}),
) {
	const validated: ValidateRequest[] = [];
	server.use(
		http.post("/api/v1/policies/validate", async ({ request }) => {
			const body = (await request.json()) as ValidateRequest;
			validated.push(body);
			return HttpResponse.json({
				valid: true,
				errors: [],
				name_taken: false,
				warnings: [],
				yaml: "kind: BackupPolicy\n",
				policy: body.policy,
				matching: { hosts: [], other_repository: [] },
				availability: [available("postgres"), available("mysql")],
				...answer(body),
			});
		}),
		http.post("/api/v1/policies/source-options", () =>
			HttpResponse.json({
				guests: [],
				pools: [],
				tags: [],
				databases: [],
				truncated_hosts: [],
				unreachable_hosts: [],
			}),
		),
		http.get("/api/v1/jobs", () =>
			HttpResponse.json({ items: [], page: 1, page_size: 50, total: 0 }),
		),
	);
	return validated;
}

function mockExisting(policy: BackupPolicy) {
	server.use(
		http.get("/api/v1/policies/pg", () => HttpResponse.json(detailOf(policy))),
		http.post("/api/v1/policies/pg/retention-preview", () =>
			HttpResponse.json({
				total: 0,
				forget: 0,
				floor: 0,
				suspicious: 0,
				truncated: 0,
				hosts: [],
				multi_instance: false,
				instances: [],
				instances_truncated: 0,
				wal: [],
			}),
		),
	);
}

async function openNewPostgres() {
	useSignedIn();
	const user = userEvent.setup();
	renderApp("/policies/new");
	await screen.findByRole("heading", { name: "New policy" });
	await user.click(await screen.findByRole("radio", { name: /PostgreSQL/ }));
	return user;
}

const dump = () =>
	screen.getByRole("radio", { name: /Each database as a dump/ });
const cluster = () =>
	screen.getByRole("radio", { name: /Whole cluster with WAL/ });

describe("PostgreSQL backup mode in the policy form", () => {
	it("offers dump by default and hides the database choice for the whole cluster", async () => {
		const validated = mockServer();
		const user = await openNewPostgres();

		expect(
			screen.getByRole("radiogroup", { name: "PostgreSQL backup mode" }),
		).toBeInTheDocument();
		expect(dump()).toBeChecked();
		expect(
			screen.getByText(
				"Restore one database at a time, to the moment of the dump",
			),
		).toBeInTheDocument();
		expect(
			screen.getByText(
				"Restore the cluster to any moment. Needs WAL archiving set up on the server",
			),
		).toBeInTheDocument();
		expect(
			screen.getByRole("radio", { name: "All databases" }),
		).toBeInTheDocument();
		expect(screen.queryByText(HINT)).not.toBeInTheDocument();

		await user.click(cluster());

		expect(cluster()).toBeChecked();
		expect(screen.getByText(HINT)).toBeInTheDocument();
		expect(
			screen.queryByRole("radio", { name: "All databases" }),
		).not.toBeInTheDocument();
		await waitFor(() =>
			expect(validated.at(-1)?.policy?.spec.source).toStrictEqual({
				type: "postgres",
				mode: "physical",
			}),
		);

		await user.click(dump());
		await user.click(screen.getByRole("radio", { name: "All databases" }));
		await waitFor(() =>
			expect(validated.at(-1)?.policy?.spec.source).toStrictEqual({
				type: "postgres",
			}),
		);
	});

	it("saves the whole cluster as a physical source", async () => {
		mockServer();
		const created: { policy: BackupPolicy }[] = [];
		server.use(
			http.post("/api/v1/policies", async ({ request }) => {
				created.push((await request.json()) as { policy: BackupPolicy });
				return HttpResponse.json(detailOf(policyOf()), { status: 201 });
			}),
			http.get("/api/v1/policies/etc-and-home", () =>
				HttpResponse.json(detailOf(policyOf())),
			),
		);
		const user = await openNewPostgres();
		await user.click(cluster());
		const save = screen.getByRole("button", { name: "Save policy" });
		await waitFor(() => expect(save).toBeEnabled());
		await user.click(save);

		await waitFor(() => expect(created).toHaveLength(1));
		expect(created[0].policy.spec.source).toStrictEqual({
			type: "postgres",
			mode: "physical",
		});
	});

	it("drops the database choice for the whole cluster and keeps it for dumps", () => {
		const picked = {
			...BLANK_SOURCE,
			type: "postgres" as const,
			databases: { mode: "pick" as const, pick: ["b", "a"], except: [] },
		};
		expect(sourceFromDraft({ ...picked, pgMode: "dump" })).toStrictEqual({
			type: "postgres",
			databases: ["a", "b"],
		});
		expect(sourceFromDraft({ ...picked, pgMode: "physical" })).toStrictEqual({
			type: "postgres",
			mode: "physical",
		});
	});

	it("moves between the modes with the arrow keys", async () => {
		mockServer();
		const user = await openNewPostgres();
		await user.click(dump());
		await user.keyboard("{ArrowDown>}");
		await waitFor(() => expect(cluster()).toBeChecked());
		await user.keyboard("{/ArrowDown}");
	});

	it("has no mode choice for MySQL", async () => {
		mockServer();
		useSignedIn();
		const user = userEvent.setup();
		renderApp("/policies/new");
		await screen.findByRole("heading", { name: "New policy" });
		await user.click(await screen.findByRole("radio", { name: /MySQL/ }));
		await screen.findByRole("radio", { name: "All schemas" });
		expect(
			screen.queryByRole("radiogroup", { name: "PostgreSQL backup mode" }),
		).not.toBeInTheDocument();
	});

	it.each([
		["physical", { type: "postgres", mode: "physical" }, true],
		["dump", { type: "postgres", mode: "dump" }, false],
		["no mode", { type: "postgres" }, false],
	] as const)(
		"opens a policy with %s mode on the matching option",
		async (_, source, isCluster) => {
			mockServer();
			mockExisting(policyOf(source as Source));
			useSignedIn();
			renderApp("/policies/pg");
			await screen.findByRole("heading", { name: "pg" });
			await waitFor(() => expect(isCluster ? cluster() : dump()).toBeChecked());
		},
	);

	it("does not add the default mode when a dump policy is saved", () => {
		for (const source of [
			{ type: "postgres", mode: "dump" },
			{ type: "postgres" },
		] as Source[]) {
			expect(
				policyFromDraft(draftFromPolicy(policyOf(source))).spec.source,
			).toStrictEqual({ type: "postgres" });
		}
		expect(
			policyFromDraft(
				draftFromPolicy(policyOf({ type: "postgres", mode: "physical" })),
			).spec.source,
		).toStrictEqual({ type: "postgres", mode: "physical" });
	});

	it("asks for the password again when the mode of a policy with retention changes", async () => {
		mockServer();
		mockExisting(policyOf({ type: "postgres" }, true));
		const bodies: { policy: BackupPolicy }[] = [];
		let steppedUp = false;
		server.use(
			http.post("/api/v1/auth/step-up", () => {
				steppedUp = true;
				return new HttpResponse(null, { status: 204 });
			}),
			http.put("/api/v1/policies/pg", async ({ request }) => {
				if (!steppedUp) {
					return HttpResponse.json(
						{ code: "step_up_required", message: "password required" },
						{ status: 403 },
					);
				}
				bodies.push((await request.json()) as { policy: BackupPolicy });
				return HttpResponse.json({
					...detailOf(policyOf({ type: "postgres", mode: "physical" }, true)),
					revision: 2,
				});
			}),
		);
		useSignedIn();
		const user = userEvent.setup();
		renderApp("/policies/pg");
		await screen.findByRole("heading", { name: "pg" });
		await waitFor(() => expect(dump()).toBeChecked());

		await user.click(cluster());
		const save = screen.getByRole("button", { name: "Save policy" });
		await waitFor(() => expect(save).toBeEnabled());
		await user.click(save);

		const dialog = await screen.findByRole("dialog", {
			name: "Confirm your password",
		});
		await user.type(
			within(dialog).getByLabelText("Password"),
			"hunter2hunter2",
		);
		await user.click(within(dialog).getByRole("button", { name: "Confirm" }));

		await waitFor(() => expect(bodies).toHaveLength(1));
		expect(bodies[0].policy.spec.source).toStrictEqual({
			type: "postgres",
			mode: "physical",
		});
		expect(bodies[0].policy.spec.retention).toStrictEqual({ keepLast: 3 });
	}, 20_000);

	it("shows a server error for spec.source.mode under the options", async () => {
		mockServer((body) =>
			body.policy?.spec.source?.type === "postgres" &&
			body.policy.spec.source.mode === "physical"
				? {
						valid: false,
						errors: [
							{
								path: "spec.source.mode",
								message: "Physical backup needs PostgreSQL 14 or newer.",
							},
						],
					}
				: {},
		);
		const user = await openNewPostgres();
		await user.click(cluster());

		expect(
			await screen.findByText("Physical backup needs PostgreSQL 14 or newer."),
		).toBeInTheDocument();
	});
});
