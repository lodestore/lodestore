/// <reference types="node" />
import { readdirSync, readFileSync } from "node:fs";
import { join, relative, sep } from "node:path";
import { describe, expect, it } from "vitest";

const SRC = join(process.cwd(), "src");

function sourceFiles(dir: string, ext: RegExp): string[] {
	return readdirSync(dir, { withFileTypes: true }).flatMap((e) => {
		const p = join(dir, e.name);
		if (e.isDirectory()) return e.name === "gen" ? [] : sourceFiles(p, ext);
		return ext.test(p) ? [p] : [];
	});
}

const files = sourceFiles(SRC, /\.tsx$/).map((p) => {
	const text = readFileSync(p, "utf8");
	return {
		rel: relative(SRC, p).split(sep).join("/"),
		text,
		lines: text.split("\n"),
	};
});

function violations(rule: string, re: RegExp, skipUi: boolean): string[] {
	return files
		.filter((f) => !(skipUi && f.rel.startsWith("components/ui/")))
		.flatMap((f) =>
			f.lines.flatMap((line, i) =>
				re.test(line) ? [`${f.rel}:${i + 1} violates "${rule}"`] : [],
			),
		);
}

describe("style rules", () => {
	const everywhere: [string, RegExp][] = [
		["no font weight 500", /\bfont-(medium|\[500\])(?![\w-])/],
		["no arbitrary text sizes", /\btext-\[\d+(\.\d+)?px\]/],
		["no text-4xl to text-9xl", /\btext-[4-9]xl\b/],
		["no six-digit hex literals", /#[0-9a-fA-F]{6}\b/],
		[
			"accent text and borders use primary-strong",
			/(?<![\w-])(?:text|border)-primary(?![\w-])/,
		],
	];
	for (const [rule, re] of everywhere) {
		it(rule, () => {
			expect(violations(rule, re, false)).toEqual([]);
		});
	}

	const offScale: [string, RegExp][] = [
		["no gap-3 or gap-5", /(?<![\w-])gap-[35](?![\w.-])/],
		["no gap-x-3 or gap-y-3", /(?<![\w-])gap-[xy]-3(?![\w.-])/],
		["no 12 px padding", /(?<![\w-])p[xylrtb]?-3(?![\w.-])/],
		[
			"no half-step gap, padding or margin",
			/(?<![\w-])(?:gap(?:-[xy])?|[pm][xylrtb]?)-\d+\.5(?![\w-])/,
		],
		["no pr-28", /(?<![\w-])pr-28(?![\w-])/],
		[
			"no break-all, paths wrap through PathText",
			/(?<![\w-])break-all(?![\w-])/,
		],
	];
	for (const [rule, re] of offScale) {
		it(`${rule} outside components/ui`, () => {
			expect(violations(rule, re, true)).toEqual([]);
		});
	}

	const literals: [string, RegExp][] = [
		["no text literals in JSX", /(?<![=-])(?<!\S )>\s*[A-Za-z][^<>{}]*[<{]/g],
		[
			"no string literals in aria-label, placeholder or title",
			/\b(?:aria-label|placeholder|title)=(?:"[^"]*[A-Za-z]|\{\s*["'`])/g,
		],
	];
	for (const [rule, re] of literals) {
		it(`${rule} outside components/ui (copy lives in copy.ts)`, () => {
			const found = files
				.filter(
					(f) =>
						!f.rel.startsWith("components/ui/") &&
						!f.rel.startsWith("test/") &&
						!f.rel.includes(".test."),
				)
				.flatMap((f) =>
					[...f.text.matchAll(re)].map((m) => {
						const line = f.text.slice(0, m.index).split("\n").length;
						return `${f.rel}:${line} violates "${rule}"`;
					}),
				);
			expect(found).toEqual([]);
		});
	}
});

describe("control borders", () => {
	const button = files.find((f) => f.rel === "components/ui/button.tsx");

	it.each(["outline", "secondary"])(
		"%s buttons draw their edge with the 3:1 --input token",
		(variant) => {
			const classes = button?.text.match(
				new RegExp(`\\b${variant}:\\s*"([^"]*)"`),
			)?.[1];
			expect(classes, `${variant} variant missing`).toBeDefined();
			expect(classes).toMatch(/(?:^|\s)border-input(?:\s|$)/);
			expect(classes).not.toMatch(/(?:^|\s)border-(?:border|transparent)\b/);
		},
	);

	it("ghost buttons are icon buttons or chevron disclosures", () => {
		const found = files
			.filter((f) => !f.rel.startsWith("components/ui/"))
			.flatMap((f) =>
				[...f.text.matchAll(/<Button\b[\s\S]*?<\/Button>/g)]
					.filter(
						(m) =>
							/variant="ghost"/.test(m[0]) &&
							!/size="icon/.test(m[0]) &&
							!/<Chevron/.test(m[0]),
					)
					.map(
						(m) => `${f.rel}:${f.text.slice(0, m.index).split("\n").length}`,
					),
			);
		expect(found).toEqual([]);
	});

	it("no Button call site swaps the edge for a faint border", () => {
		expect(
			violations(
				"no faint Button border",
				/<Button\b[^>]*className=["{][^>]*\bborder-(?:border|transparent|0)\b/,
				true,
			),
		).toEqual([]);
	});
});

// Requests that change nothing: the server does not record them.
const READ_ONLY = new Set([
	"cancelFind",
	"checkHostKey",
	"checkStorage",
	"createDownload",
	"retentionPreview",
	"sourceOptions",
	"startFind",
	"summarizeSelection",
	"validate",
	"validateCheckSettings",
	"validatePolicy",
	"verify",
	"verifyKey",
	"verifyLink",
]);

// Files that show an error or call a mutation, but never a recorded one.
const NEVER_RECORDED: Record<string, string> = {
	"web/src/components/labels-editor.tsx": "shows its own input validation",
	"web/src/components/policies/retention-preview.tsx":
		"counts and changes nothing",
	"web/src/components/restore/file-browser.tsx": "reads only",
	"web/src/components/restore/find/find-status.tsx": "reads only",
	"web/src/components/restore/restore-workspace.tsx": "reads only",
	"web/src/components/restore/search-results.tsx": "reads only",
	"web/src/components/ui/field.tsx": "prints what it is given",
	"web/src/components/wizard/agent-rights-tasks.tsx": "reads only",
};

// A request whose refusal another file shows; that file is checked instead.
const SHOWN_BY: Record<string, string> = {
	"web/src/lib/session.ts": "web/src/components/route-error.tsx",
};

// Not converted to failure() yet.
const PENDING = new Set([
	"web/src/routes/_app/settings/users/index.tsx",
	"web/src/components/settings/create-token-dialog.tsx",
	"web/src/components/settings/revoke-token-dialog.tsx",
	"web/src/components/settings/notifications/channel-form.tsx",
	"web/src/components/settings/notifications/channels-table.tsx",
	"web/src/components/settings/notifications/delete-channel-dialog.tsx",
	"web/src/components/settings/notifications/thresholds-card.tsx",
	"web/src/components/settings/user/user-cards.tsx",
	"web/src/components/settings/users/change-role-dialog.tsx",
	"web/src/components/settings/users/invite-user-dialog.tsx",
	"web/src/components/settings/users/user-action-dialogs.tsx",
	"web/src/components/add-host-panel.tsx",
	"web/src/components/hosts/agent-update/use-rollout.ts",
	"web/src/components/hosts/edit-labels-dialog.tsx",
	"web/src/components/hosts/revoke-host-dialog.tsx",
	"web/src/components/hosts/run-backup-button.tsx",
	"web/src/components/hosts/snapshots-table.tsx",
	"web/src/components/jobs/cancel-job-dialog.tsx",
	"web/src/components/overview/fleet-table.tsx",
	"web/src/components/overview/silence-menu.tsx",
	"web/src/components/policies/delete-policy-dialog.tsx",
	"web/src/components/policies/policy-editor.tsx",
	"web/src/components/policies/run-now-dialog.tsx",
	"web/src/components/repos/catalog-card.tsx",
	"web/src/components/repos/checks/check-level-item.tsx",
	"web/src/components/repos/checks/check-settings.tsx",
	"web/src/components/repos/checks/checks-card.tsx",
	"web/src/components/repos/guarantee-banner.tsx",
	"web/src/components/repos/guarantee-card.tsx",
	"web/src/components/repos/reclaim/quarantine.tsx",
	"web/src/components/repos/reclaim/reclaim-card.tsx",
	"web/src/components/repos/reclaim/reclaim-settings.tsx",
	"web/src/components/repos/reclaim/writer-markers.tsx",
	"web/src/components/repos/storage-checks-card.tsx",
	"web/src/routes/_app/settings/repositories/index.tsx",
	"web/src/components/repos/host-key-recheck.tsx",
	"web/src/components/repos/limit-agent-rights-sheet.tsx",
	"web/src/components/wizard/connect-existing-step.tsx",
	"web/src/components/wizard/host-key-confirm.tsx",
	"web/src/components/wizard/recovery-key-step.tsx",
	"web/src/components/wizard/repository-wizard.tsx",
	"web/src/components/restore/db-restore-dialog.tsx",
	"web/src/components/restore/download-dialog.tsx",
	"web/src/components/restore/guest-restore-parts.tsx",
	"web/src/components/restore/pg-pitr-dialog.tsx",
	"web/src/components/restore/restore-dialog.tsx",
	"web/src/components/snapshots/snapshot-dialogs.tsx",
]);

describe("audit refusals", () => {
	const endpoints = readFileSync(join(SRC, "api/gen/endpoints.ts"), "utf8");
	const operations = [
		...endpoints.matchAll(
			/export const (\w+) = \((?:(?!export const)[\s\S])*?method: '(?:POST|PUT|PATCH|DELETE)'/g,
		),
	].map((m) => m[1]);
	const changing = new Set(
		operations
			.filter((name) => !READ_ONLY.has(name))
			.flatMap((name) => [name, `use${name[0].toUpperCase()}${name.slice(1)}`]),
	);

	/** Whether the file takes a changing request from the generated client. */
	const calls = (text: string) =>
		[
			...text.matchAll(/import \{([^}]*)\} from "@\/api\/gen\/endpoints"/g),
		].some((m) =>
			m[1].split(",").some((name) => changing.has(name.trim().split(" ")[0])),
		);

	const sources = sourceFiles(SRC, /\.tsx?$/)
		.map((p) => ({
			path: `web/src/${relative(SRC, p).split(sep).join("/")}`,
			text: readFileSync(p, "utf8"),
		}))
		.filter(
			(f) =>
				!f.path.startsWith("web/src/test/") &&
				!f.path.includes(".test.") &&
				f.path !== "web/src/lib/failure.tsx",
		);

	const shows = (text: string) =>
		/from "@\/lib\/failure"/.test(text) &&
		/\b(?:failure|toastFailure)\(/.test(text);

	const acts = (text: string) =>
		calls(text) || /\.mutate(?:Async)?\(|[eE]rror\??\.message\b/.test(text);

	/** Where each `failure(…)` and `toastFailure(…)` call starts and ends. */
	function covered(text: string): [number, number][] {
		return [...text.matchAll(/\b(?:failure|toastFailure)\(/g)].map((m) => {
			let end = m.index + m[0].length;
			for (let depth = 1; depth > 0 && end < text.length; end++) {
				if (text[end] === "(") depth++;
				if (text[end] === ")") depth--;
			}
			return [m.index, end];
		});
	}

	it("knows the changing requests of the API", () => {
		expect(operations).toContain("createRestore");
		expect([...READ_ONLY].filter((n) => !operations.includes(n))).toEqual([]);
	});

	it("every failed action shows an audit failure", () => {
		const found = sources
			.filter(
				(f) =>
					!PENDING.has(f.path) &&
					!(f.path in NEVER_RECORDED) &&
					!(f.path in SHOWN_BY) &&
					acts(f.text) &&
					!shows(f.text),
			)
			.map((f) => f.path);
		expect(found).toEqual([]);
	});

	it("every submit and refusal text goes through failure()", () => {
		const found = sources
			.filter((f) => !PENDING.has(f.path))
			.flatMap((f) => {
				const spans = covered(f.text);
				return [...f.text.matchAll(/\berrors\.(?:submit|refused)\b/g)]
					.filter((m) => !spans.some(([a, b]) => m.index > a && m.index < b))
					.map(
						(m) => `${f.path}:${f.text.slice(0, m.index).split("\n").length}`,
					);
			});
		expect(found).toEqual([]);
	});

	it("the exceptions are still needed and hold", () => {
		for (const path of Object.keys(NEVER_RECORDED)) {
			const text = sources.find((f) => f.path === path)?.text ?? "";
			expect(acts(text), `${path} needs no exception`).toBe(true);
			expect(calls(text), `${path} makes a recorded request`).toBe(false);
		}
		for (const [path, shownBy] of Object.entries(SHOWN_BY)) {
			const caller = sources.find((f) => f.path === path)?.text ?? "";
			const viewer = sources.find((f) => f.path === shownBy)?.text ?? "";
			expect(calls(caller), `${path} needs no exception`).toBe(true);
			expect(shows(viewer), `${shownBy} shows no refusal`).toBe(true);
		}
	});
});
