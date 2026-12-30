import { useQueryClient } from "@tanstack/react-query";
import { useBlocker, useNavigate } from "@tanstack/react-router";
import {
	type ReactNode,
	type RefObject,
	useEffect,
	useRef,
	useState,
} from "react";
import { toast } from "sonner";
import {
	getGetPolicyQueryKey,
	getListPoliciesQueryKey,
	useCreatePolicy,
	useUpdatePolicy,
	useValidatePolicy,
} from "@/api/gen/endpoints";
import type {
	PolicyDetail,
	PolicyInput,
	RepositorySummary,
	RetentionPreview as RetentionPreviewData,
	SourceAvailability,
	ValidateResponse,
} from "@/api/gen/model";
import { EditorFooter } from "@/components/policies/editor-footer";
import { problemsByPath } from "@/components/policies/form-field";
import { ManagedAlert } from "@/components/policies/managed";
import { MatchingHosts } from "@/components/policies/matching-hosts";
import {
	draftFromPolicy,
	type PolicyDraft,
	PolicyForm,
	policyFromDraft,
	retentionFromDraft,
	sourceFromDraft,
} from "@/components/policies/policy-form";
import {
	PolicyYamlEditor,
	type SyncState,
} from "@/components/policies/policy-yaml";
import { hasRetention } from "@/components/policies/retention-panel";
import {
	forgetTotals,
	InstancePreview,
	RetentionPreview,
	useRetentionPreviewState,
} from "@/components/policies/retention-preview";
import { SaveRetentionDialog } from "@/components/policies/save-retention-dialog";
import { Alert, AlertDescription } from "@/components/ui/alert";
import {
	AlertDialog,
	AlertDialogAction,
	AlertDialogCancel,
	AlertDialogContent,
	AlertDialogDescription,
	AlertDialogFooter,
	AlertDialogHeader,
	AlertDialogTitle,
} from "@/components/ui/alert-dialog";
import { Button } from "@/components/ui/button";
import { Tabs, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { copy } from "@/copy";
import { failure } from "@/lib/failure";
import { useCan } from "@/lib/session";
import { cn } from "@/lib/utils";

const DEBOUNCE_MS = 400;

type Tab = "form" | "yaml";
type Input = Pick<PolicyInput, "policy" | "yaml">;

function initialState(
	detail: PolicyDetail | undefined,
	starter: PolicyDraft | undefined,
) {
	if (detail) {
		const draft = draftFromPolicy(detail.policy);
		const result: ValidateResponse = {
			valid: true,
			errors: [],
			name_taken: false,
			policy: detail.policy,
			yaml: detail.yaml,
			matching: detail.matching,
			warnings: detail.warnings,
			schedule: detail.schedule,
			availability: [],
		};
		return {
			draft,
			yaml: detail.yaml,
			json: JSON.stringify(policyFromDraft(draft)),
			result,
		};
	}
	const draft = starter as PolicyDraft;
	return {
		draft,
		yaml: "",
		json: JSON.stringify(policyFromDraft(draft)),
		result: undefined,
	};
}

export function PolicyEditor({
	detail,
	starter,
	repositories,
	onChangedChange,
	leaving,
	previewTab = "policy",
	onPreviewTab,
	children,
}: {
	detail?: PolicyDetail;
	starter?: PolicyDraft;
	repositories: RepositorySummary[];
	onChangedChange?: (changed: boolean) => void;
	leaving?: RefObject<boolean>;
	previewTab?: "policy" | "preview";
	onPreviewTab?: (tab: "policy" | "preview") => void;
	children?: ReactNode;
}) {
	const isNew = detail === undefined;
	const canWrite = useCan()("policies:write");
	const navigate = useNavigate();
	const queryClient = useQueryClient();
	const [initial, setInitial] = useState(() => initialState(detail, starter));
	const [baseRevision, setBaseRevision] = useState(detail?.revision);
	const [draft, setDraft] = useState<PolicyDraft>(initial.draft);
	const [yaml, setYaml] = useState(initial.yaml);
	const [source, setSource] = useState<Tab>("form");
	const [tab, setTab] = useState<Tab>("form");
	const [result, setResult] = useState(initial.result);
	const [settled, setSettled] = useState(!isNew);
	const [blocked, setBlocked] = useState(false);
	const [formRefused, setFormRefused] = useState(false);
	const [checkFailed, setCheckFailed] = useState(false);
	const [availability, setAvailability] = useState<SourceAvailability[]>();
	const [probeFailed, setProbeFailed] = useState(false);
	const checked = useRef(false);
	const [confirming, setConfirming] = useState<RetentionPreviewData>();
	const timer = useRef<ReturnType<typeof setTimeout>>(undefined);
	const latest = useRef(0);
	const ownBypass = useRef(false);
	const bypass = leaving ?? ownBypass;
	const yamlField = useRef<HTMLTextAreaElement>(null);
	const validate = useValidatePolicy();
	const probe = useValidatePolicy();
	const create = useCreatePolicy();
	const update = useUpdatePolicy();
	const saving = create.isPending || update.isPending;
	const conflict = update.error?.code === "policy_conflict";
	const saveError = conflict ? null : (create.error ?? update.error);

	function check(input: Input, after?: (response: ValidateResponse) => void) {
		const ticket = ++latest.current;
		setCheckFailed(false);
		validate.mutate(
			{ data: { ...input, original_name: detail?.name } },
			{
				onSuccess: (response) => {
					if (ticket !== latest.current) return;
					checked.current = true;
					setAvailability(response.availability);
					setResult(response);
					setSettled(true);
					if (response.valid && input.yaml != null && response.policy) {
						setDraft(draftFromPolicy(response.policy));
					} else if (response.valid && response.yaml != null) {
						setYaml(response.yaml);
					}
					after?.(response);
				},
				onError: () => {
					if (ticket === latest.current) setCheckFailed(true);
				},
			},
		);
	}

	function schedule(input: Input) {
		clearTimeout(timer.current);
		latest.current += 1;
		setSettled(false);
		timer.current = setTimeout(() => check(input), DEBOUNCE_MS);
	}

	useEffect(() => {
		if (isNew) check({ policy: policyFromDraft(initial.draft) });
		else {
			probe.mutate(
				{
					data: {
						policy: policyFromDraft(initial.draft),
						original_name: detail?.name,
					},
				},
				{
					onSuccess: (response) => {
						if (!checked.current) setAvailability(response.availability);
					},
					onError: () => setProbeFailed(true),
				},
			);
		}
		return () => {
			clearTimeout(timer.current);
			latest.current += 1;
		};
	}, []);

	function editForm(next: PolicyDraft) {
		setDraft(next);
		setFormRefused(false);
		setSource("form");
		schedule({ policy: policyFromDraft(next) });
	}

	function editYaml(next: string) {
		setYaml(next);
		setSource("yaml");
		setBlocked(false);
		schedule({ yaml: next });
	}

	function refuseForm() {
		setBlocked(true);
		setTimeout(() => yamlField.current?.focus(), 0);
	}

	function changeTab(next: string) {
		if (next === "form") {
			if (source === "form") return setTab("form");
			if (settled) return result?.valid ? setTab("form") : refuseForm();
			clearTimeout(timer.current);
			return check({ yaml }, (response) =>
				response.valid ? setTab("form") : refuseForm(),
			);
		}
		if (source === "yaml") return setTab("yaml");
		const showYaml = (response: ValidateResponse) =>
			response.valid ? setTab("yaml") : setFormRefused(true);
		if (settled && result) return showYaml(result);
		clearTimeout(timer.current);
		check({ policy: policyFromDraft(draft) }, showYaml);
	}

	const changed =
		source === "yaml"
			? isNew || yaml !== initial.yaml
			: JSON.stringify(policyFromDraft(draft)) !== initial.json;
	useEffect(() => {
		onChangedChange?.(changed);
	}, [changed, onChangedChange]);

	function rebase(next: PolicyDetail) {
		const fresh = initialState(next, undefined);
		clearTimeout(timer.current);
		latest.current += 1;
		create.reset();
		update.reset();
		setInitial(fresh);
		setBaseRevision(next.revision);
		setDraft(fresh.draft);
		setYaml(fresh.yaml);
		setSource("form");
		setBlocked(false);
		setResult(fresh.result);
		setSettled(true);
	}

	const behind = detail !== undefined && detail.revision > (baseRevision ?? 0);
	useEffect(() => {
		if (detail && behind && !changed) rebase(detail);
	}, [behind, changed]);

	const rules = retentionFromDraft(draft.retention);
	const rulesChanged =
		JSON.stringify(rules) !==
		JSON.stringify(retentionFromDraft(initial.draft.retention));
	const retentionFailing = (result?.errors ?? []).some((problem) =>
		problem.path?.startsWith("spec.retention"),
	);
	const preview = useRetentionPreviewState({
		name: detail?.name,
		retention: rules,
		timezone: draft.schedule.timezone || "UTC",
		enabled: !isNew && !retentionFailing,
	});
	const multiInstance = preview.data?.multi_instance === true;
	const outerTab = multiInstance ? previewTab : "policy";
	const previewPending = !isNew && rulesChanged && rules && !preview.fresh;

	const nameTaken = isNew && result?.name_taken === true;
	const noHostsPicked =
		source === "form" && draft.hostMode === "list" && draft.hosts.length === 0;
	const noSourcePicked =
		source === "form" &&
		draft.source.type !== "files" &&
		sourceFromDraft(draft.source) === undefined;
	const canSave =
		!noHostsPicked &&
		!noSourcePicked &&
		(isNew || changed) &&
		settled &&
		result?.valid === true &&
		!nameTaken &&
		!behind &&
		!previewPending &&
		!saving;

	function save() {
		const data: PolicyInput =
			source === "yaml" ? { yaml } : { policy: policyFromDraft(draft) };
		const done = (saved: PolicyDetail) => {
			toast.success(
				saved.managed_by
					? copy.policies.editor.savedManaged(saved.name, saved.managed_by)
					: copy.policies.editor.saved(saved.name),
				saved.managed_by ? { duration: 4000 } : undefined,
			);
			queryClient.setQueryData(getGetPolicyQueryKey(saved.name), saved);
			void queryClient.invalidateQueries({
				queryKey: getListPoliciesQueryKey(),
			});
			if (isNew) {
				bypass.current = true;
				void navigate({ to: "/policies/$name", params: { name: saved.name } });
			} else {
				rebase(saved);
			}
		};
		if (detail) {
			update.mutate(
				{
					name: detail.name,
					data: { ...data, base_revision: baseRevision ?? 0 },
				},
				{
					onSuccess: done,
					onError: (error) => {
						if (error.code === "policy_conflict") {
							void queryClient.invalidateQueries({
								queryKey: getGetPolicyQueryKey(detail.name),
							});
						}
					},
				},
			);
		} else create.mutate({ data }, { onSuccess: done });
	}

	function requestSave() {
		if (rulesChanged && preview.fresh && preview.data) {
			const { forget, batches } = forgetTotals(preview.data);
			if (forget + batches >= 1) return setConfirming(preview.data);
		}
		save();
	}

	function discard() {
		clearTimeout(timer.current);
		latest.current += 1;
		create.reset();
		update.reset();
		setDraft(initial.draft);
		setYaml(initial.yaml);
		setSource("form");
		setBlocked(false);
		setFormRefused(false);
		setCheckFailed(false);
		setResult(initial.result);
		setSettled(!isNew);
		if (isNew) check({ policy: policyFromDraft(initial.draft) });
	}

	const blocker = useBlocker({
		shouldBlockFn: ({ current, next }) =>
			changed && !bypass.current && current.pathname !== next.pathname,
		enableBeforeUnload: () => changed && !bypass.current,
		withResolver: true,
	});

	const text = copy.policies;
	const rejected = settled && result && !result.valid ? result : undefined;
	const yamlProblems = source === "yaml" ? (rejected?.errors ?? []) : [];
	const sync: SyncState = checkFailed
		? { kind: "failed" }
		: !settled
			? { kind: "updating" }
			: rejected
				? { kind: "errors", count: rejected.errors.length }
				: { kind: "sync" };
	const formLocked = source === "yaml" && result?.valid === false;
	const hasLabels = draft.labels.some((label) => label.key !== "");

	return (
		<div className="flex min-w-0 flex-col gap-6">
			{detail?.managed_by && <ManagedAlert manager={detail.managed_by} />}
			{(behind || conflict) && changed && detail && (
				<Alert>
					<AlertDescription className="flex items-center justify-between gap-4">
						{text.editor.changedElsewhere}
						<Button
							type="button"
							variant="secondary"
							size="sm"
							disabled={!behind}
							onClick={() => rebase(detail)}
						>
							{text.editor.reload}
						</Button>
					</AlertDescription>
				</Alert>
			)}
			<MatchingHosts
				matching={result?.valid ? (result.matching ?? undefined) : undefined}
				warnings={result?.valid ? result.warnings : []}
				selectorEmpty={draft.hostMode === "labels" && !hasLabels}
				notice={noHostsPicked ? text.form.pickAtLeastOne : undefined}
				sourceType={
					result?.valid ? result.policy?.spec.source?.type : undefined
				}
				invalid={rejected !== undefined}
				refreshing={!settled && !checkFailed}
				failed={checkFailed}
				onRetry={() =>
					check(
						source === "yaml" ? { yaml } : { policy: policyFromDraft(draft) },
					)
				}
			/>
			{multiInstance && preview.data && (
				<Tabs
					value={outerTab}
					onValueChange={(value) =>
						onPreviewTab?.(value as "policy" | "preview")
					}
				>
					<TabsList variant="line">
						<TabsTrigger value="policy" className="after:bg-primary-strong">
							{text.tabs.policy}
						</TabsTrigger>
						<TabsTrigger value="preview" className="after:bg-primary-strong">
							{text.tabs.preview}
							<span
								className={cn(
									"text-sm font-normal text-muted-foreground",
									outerTab === "preview" && "text-primary-strong",
								)}
							>
								{preview.data.forget > 0
									? text.retention.preview.tabCount(preview.data.forget)
									: forgetTotals(preview.data).batches > 0
										? text.retention.wal.tabCount
										: text.retention.preview.tabCountZero}
							</span>
						</TabsTrigger>
					</TabsList>
				</Tabs>
			)}
			{outerTab === "preview" && preview.data && (
				<InstancePreview state={preview} rules={rules} changed={rulesChanged} />
			)}
			<div
				className={cn(
					"@container flex flex-col gap-6",
					outerTab === "preview" && "hidden",
				)}
			>
				<Tabs value={tab} onValueChange={changeTab} className="gap-4">
					<TabsList variant="line" className="@min-[960px]:hidden">
						<TabsTrigger value="form" className="after:bg-primary-strong">
							{text.editor.tabForm}
						</TabsTrigger>
						<TabsTrigger value="yaml" className="after:bg-primary-strong">
							{text.editor.tabYaml}
						</TabsTrigger>
					</TabsList>
					<div className="grid items-start gap-6 @min-[960px]:grid-cols-[minmax(0,1fr)_minmax(0,1fr)]">
						<div
							role="group"
							aria-label={text.panes.formAria}
							className={cn(
								"min-w-0 @min-[960px]:block",
								tab === "form" ? "block" : "hidden",
							)}
						>
							<div className="flex flex-col gap-4">
								{formLocked && (
									<Alert variant="destructive" role="alert">
										<AlertDescription>
											{text.editor.yamlInvalid}
										</AlertDescription>
									</Alert>
								)}
								<fieldset
									disabled={formLocked}
									className={cn("min-w-0", formLocked && "opacity-60")}
								>
									<PolicyForm
										draft={draft}
										onChange={editForm}
										problems={problemsByPath(rejected?.errors ?? [])}
										repositories={repositories}
										readOnly={!canWrite}
										retained={hasRetention(initial.draft.retention)}
										nameLocked={!isNew}
										nameTaken={nameTaken}
										availability={availability}
										sourceState={
											checkFailed || probeFailed
												? "failed"
												: availability === undefined
													? "loading"
													: "ready"
										}
										schedule={result?.valid ? result.schedule : undefined}
										schedulePending={!settled && !checkFailed}
										retentionPreview={
											<RetentionPreview
												state={preview}
												isNew={isNew}
												hasRules={hasRetention(draft.retention)}
												changed={rulesChanged}
												onOpen={() => onPreviewTab?.("preview")}
											/>
										}
									/>
								</fieldset>
							</div>
						</div>
						<PolicyYamlEditor
							className={cn(
								"@min-[960px]:flex",
								tab === "yaml" ? "flex" : "hidden",
							)}
							value={yaml}
							onChange={editYaml}
							problems={yamlProblems}
							blocked={blocked}
							stale={source === "form" && rejected !== undefined}
							sync={sync}
							textareaRef={yamlField}
							readOnly={!canWrite}
						/>
					</div>
				</Tabs>

				{formRefused && (
					<Alert variant="destructive" role="alert">
						<AlertDescription>{text.editor.formBlocked}</AlertDescription>
					</Alert>
				)}
				{saveError && (
					<Alert variant="destructive" role="alert">
						<AlertDescription>
							{failure(saveError, text.editor.saveFailed(saveError.message))}
						</AlertDescription>
					</Alert>
				)}
				{rejected && source === "form" && (isNew || changed) && (
					<p className="text-sm text-muted-foreground">
						{text.editor.cannotSave(rejected.errors[0]?.message ?? "")}
					</p>
				)}
			</div>
			{children}
			{canWrite && (
				<EditorFooter
					dirty={isNew || changed}
					canSave={canSave}
					canDiscard={changed}
					saving={saving}
					onSave={requestSave}
					onDiscard={discard}
				/>
			)}

			<SaveRetentionDialog
				preview={confirming}
				onCancel={() => setConfirming(undefined)}
				onConfirm={() => {
					setConfirming(undefined);
					save();
				}}
			/>

			<AlertDialog open={blocker.status === "blocked"}>
				<AlertDialogContent>
					<AlertDialogHeader>
						<AlertDialogTitle>{text.leave.title}</AlertDialogTitle>
						<AlertDialogDescription>{text.leave.body}</AlertDialogDescription>
					</AlertDialogHeader>
					<AlertDialogFooter>
						<AlertDialogCancel onClick={() => blocker.reset?.()}>
							{text.leave.keep}
						</AlertDialogCancel>
						<AlertDialogAction
							variant="destructive"
							onClick={() => blocker.proceed?.()}
						>
							{text.leave.leave}
						</AlertDialogAction>
					</AlertDialogFooter>
				</AlertDialogContent>
			</AlertDialog>
		</div>
	);
}
