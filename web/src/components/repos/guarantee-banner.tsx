import { useQueryClient } from "@tanstack/react-query";
import { Link } from "@tanstack/react-router";
import { Info, TriangleAlert } from "lucide-react";
import { type ReactNode, useState } from "react";
import {
	getGetRepositoryQueryKey,
	getListRepositoriesQueryKey,
	useAcceptGuarantee,
} from "@/api/gen/endpoints";
import type { RepositoryDetail } from "@/api/gen/model";
import {
	GuaranteeNotes,
	levelName,
	UNCHECKED_LEVEL,
	WEAK_LEVEL,
} from "@/components/guarantee-notes";
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { Spinner } from "@/components/ui/spinner";
import { copy } from "@/copy";
import { failure } from "@/lib/failure";
import { useCan } from "@/lib/session";

const STRENGTH: Record<string, number> = {
	[WEAK_LEVEL]: 0,
	overwrite_keeps_old_version: 1,
	create_only_enforced: 2,
};

export const GUARANTEE_STALE_MS = 48 * 60 * 60 * 1000;

type Measured = Pick<
	RepositoryDetail,
	"guarantee_level" | "guarantee_accepted"
>;

export function isBelowAccepted(level: string, accepted: string): boolean {
	if (level === UNCHECKED_LEVEL) return false;
	return accepted === UNCHECKED_LEVEL
		? level === WEAK_LEVEL
		: (STRENGTH[level] ?? 0) < (STRENGTH[accepted] ?? 0);
}

export type GuaranteeAge =
	| "lower"
	| "stale"
	| "never"
	| "accepted"
	| "checked"
	| "none";

export function guaranteeAge(
	repository: Measured & Pick<RepositoryDetail, "guarantee_checked_at">,
	now: number,
): GuaranteeAge {
	const checkedAt = repository.guarantee_checked_at;
	const unchecked = repository.guarantee_level === UNCHECKED_LEVEL;
	if (
		isBelowAccepted(repository.guarantee_level, repository.guarantee_accepted)
	)
		return "lower";
	if (checkedAt == null) return unchecked ? "none" : "never";
	if (now - checkedAt > GUARANTEE_STALE_MS) return "stale";
	return repository.guarantee_level === WEAK_LEVEL &&
		repository.guarantee_accepted === WEAK_LEVEL
		? "accepted"
		: "checked";
}

export type GuaranteeBannerKind = "unchecked" | "downgrade" | "weak" | "notes";

export function guaranteeBannerKind(
	repository: Pick<
		RepositoryDetail,
		"guarantee_level" | "guarantee_accepted" | "guarantee_notes"
	>,
): GuaranteeBannerKind | undefined {
	const level = repository.guarantee_level;
	if (level === UNCHECKED_LEVEL) return "unchecked";
	if (isBelowAccepted(level, repository.guarantee_accepted)) return "downgrade";
	if (level === WEAK_LEVEL) return "weak";
	return repository.guarantee_notes.length > 0 ? "notes" : undefined;
}

export function GuaranteeBanner({
	repository,
}: {
	repository: RepositoryDetail;
}) {
	const queryClient = useQueryClient();
	const [error, setError] = useState<ReactNode>();
	const canAccept = useCan()("repos:write");
	const refetch = () =>
		Promise.all([
			queryClient.invalidateQueries({
				queryKey: getGetRepositoryQueryKey(repository.id),
			}),
			queryClient.invalidateQueries({
				queryKey: getListRepositoriesQueryKey(),
			}),
		]);
	const accept = useAcceptGuarantee({
		mutation: {
			onMutate: () => setError(undefined),
			onError: (e) => {
				if (e.status === 409) {
					setError(copy.guarantee.levelChanged);
					void refetch();
					return;
				}
				setError(
					failure(
						e,
						copy.errors.submit(copy.guarantee.acceptFailed, e.message),
					),
				);
			},
			onSuccess: refetch,
		},
	});
	const kind = guaranteeBannerKind(repository);
	if (!kind) return null;

	const title = {
		unchecked: copy.guarantee.uncheckedTitle,
		downgrade: copy.guarantee.downgradeTitle,
		weak: copy.guarantee.weakTitle,
		notes: copy.guarantee.notesTitle,
	}[kind];

	return (
		<Alert className={kind === "notes" ? undefined : "text-warning"}>
			{kind === "notes" ? <Info aria-hidden /> : <TriangleAlert aria-hidden />}
			<AlertTitle>{title}</AlertTitle>
			<AlertDescription className="flex flex-col gap-4 [&_p:not(:last-child)]:mb-0">
				{kind === "unchecked" && <p>{copy.guarantee.uncheckedBody}</p>}
				{kind === "downgrade" && (
					<p>
						{copy.guarantee.downgradeBody(
							levelName(repository.guarantee_accepted),
							levelName(repository.guarantee_level),
						)}
					</p>
				)}
				<GuaranteeNotes codes={repository.guarantee_notes} />
				{kind === "unchecked" && (
					<Link
						to="/settings/repositories/$id"
						params={{ id: repository.id }}
						hash="storage-checks"
						className="w-fit text-primary-strong underline"
					>
						{copy.guarantee.seeChecks}
					</Link>
				)}
				{kind === "downgrade" && canAccept && (
					<div>
						<Button
							type="button"
							variant="outline"
							className="text-foreground"
							disabled={accept.isPending}
							onClick={() =>
								accept.mutate({
									id: repository.id,
									data: { expected_level: repository.guarantee_level },
								})
							}
						>
							{accept.isPending && <Spinner />}
							{accept.isPending
								? copy.guarantee.accepting
								: copy.guarantee.acceptNewLevel}
						</Button>
					</div>
				)}
				{error && <p role="alert">{error}</p>}
			</AlertDescription>
		</Alert>
	);
}
