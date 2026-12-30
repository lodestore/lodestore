import { useQuery, useQueryClient } from "@tanstack/react-query";
import {
	createFileRoute,
	Link,
	useLocation,
	useNavigate,
} from "@tanstack/react-router";
import { CircleAlert } from "lucide-react";
import { type FormEvent, type ReactNode, useState } from "react";
import { ApiError } from "@/api/fetcher";
import { useAcceptLink, verifyLink } from "@/api/gen/endpoints";
import { Alert, AlertDescription } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import {
	Field,
	FieldDescription,
	FieldError,
	FieldGroup,
	FieldLabel,
} from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import { Spinner } from "@/components/ui/spinner";
import { copy } from "@/copy";
import { failure, isAuditRefusal } from "@/lib/failure";
import { sessionQuery } from "@/lib/session";

const MIN_PASSWORD = 12;

// No redirect for a signed-in user: the person opening the link may be someone else.
export const Route = createFileRoute("/_auth/join")({
	component: JoinPage,
});

function JoinPage() {
	// The token sits in the fragment, which never reaches a server or a proxy log.
	const token = useLocation({ select: (location) => location.hash });
	// Keyed, so another link opened in this tab keeps nothing of the previous one.
	return <JoinLink key={token} token={token} />;
}

const status = (error: unknown) =>
	error instanceof ApiError ? error.status : undefined;

function linkError(error: Error, action: string) {
	const retryAfter = error instanceof ApiError ? error.retryAfter : undefined;
	if (status(error) === 429) return copy.login.rateLimited(retryAfter ?? 60);
	if (status(error) === 503 && !isAuditRefusal(error)) {
		return copy.login.busy(retryAfter ?? 5);
	}
	return failure(error, copy.errors.submit(action, error.message));
}

function toLogin(navigate: ReturnType<typeof useNavigate>) {
	return navigate({
		to: "/login",
		search: { next: undefined, expired: undefined },
		replace: true,
	});
}

function Heading({ title, lead }: { title: string; lead: string }) {
	return (
		<div className="flex flex-col gap-2">
			<h1 data-page-title className="text-2xl font-semibold wrap-anywhere">
				{title}
			</h1>
			<p className="text-base text-muted-foreground wrap-anywhere">{lead}</p>
		</div>
	);
}

function ErrorAlert({ text }: { text: ReactNode }) {
	return (
		<Alert variant="destructive">
			<CircleAlert aria-hidden />
			<AlertDescription>{text}</AlertDescription>
		</Alert>
	);
}

function JoinLink({ token }: { token: string }) {
	const navigate = useNavigate();
	const queryClient = useQueryClient();
	const accept = useAcceptLink();
	const check = useQuery({
		queryKey: ["auth/link", token],
		queryFn: ({ signal }) => verifyLink({ token }, undefined, signal),
		// Off after success: clearing the cache must not check the used link again.
		enabled: token !== "" && !accept.isSuccess,
		retry: false,
		staleTime: Number.POSITIVE_INFINITY,
		gcTime: 0,
		refetchOnWindowFocus: false,
	});

	const [password, setPassword] = useState("");
	const [confirm, setConfirm] = useState("");
	const [passwordInvalid, setPasswordInvalid] = useState(false);
	const [mismatch, setMismatch] = useState(false);

	if (!token || status(check.error) === 404 || status(accept.error) === 404) {
		return (
			<>
				<Heading title={copy.join.brokenTitle} lead={copy.join.brokenLead} />
				<Button asChild variant="outline" size="lg" className="w-full">
					<Link to="/login" search={{ next: undefined, expired: undefined }}>
						{copy.join.toSignIn}
					</Link>
				</Button>
			</>
		);
	}
	if (check.error) {
		return <ErrorAlert text={linkError(check.error, copy.join.checkAction)} />;
	}
	const link = check.data;
	if (!link) {
		return (
			<div className="flex justify-center py-6">
				<Spinner className="size-6" />
			</div>
		);
	}

	function onSubmit(event: FormEvent) {
		event.preventDefault();
		if (accept.isPending) return;
		const tooShort = password.length < MIN_PASSWORD;
		const different = password !== confirm;
		setPasswordInvalid(tooShort);
		setMismatch(!tooShort && different);
		accept.reset();
		if (tooShort || different) return;
		accept.mutate(
			{ data: { token, password } },
			{
				onSuccess: async () => {
					// Another user of this browser may have left data in the cache.
					queryClient.clear();
					try {
						await queryClient.fetchQuery(sessionQuery);
					} catch {
						await toLogin(navigate);
						return;
					}
					await navigate({ to: "/hosts", replace: true });
				},
				onError: (e) => {
					setPassword("");
					setConfirm("");
					// The password is stored, only the session was refused.
					if (status(e) === 401) void toLogin(navigate);
				},
			},
		);
	}

	const invite = link.kind === "invite";
	return (
		<>
			<Heading
				title={
					invite ? copy.join.inviteTitle(link.username) : copy.join.resetTitle
				}
				lead={
					invite
						? copy.join.inviteLead(link.invited_by, link.role)
						: copy.join.resetLead(link.username, window.location.host)
				}
			/>
			<form onSubmit={onSubmit} noValidate>
				<FieldGroup className="gap-6">
					{/* Lets a password manager save the password under this name. */}
					<input
						type="text"
						name="username"
						autoComplete="username"
						value={link.username}
						readOnly
						hidden
					/>
					<Field>
						<FieldLabel htmlFor="password">{copy.auth.password}</FieldLabel>
						<Input
							id="password"
							name="password"
							type="password"
							autoComplete="new-password"
							autoFocus
							aria-describedby="password-hint"
							aria-invalid={passwordInvalid}
							disabled={accept.isPending}
							value={password}
							onChange={(e) => setPassword(e.target.value)}
						/>
						<FieldDescription
							id="password-hint"
							className={passwordInvalid ? "text-destructive" : ""}
						>
							{copy.setup.passwordRule}
						</FieldDescription>
					</Field>
					<Field>
						<FieldLabel htmlFor="confirm">
							{copy.setup.confirmPassword}
						</FieldLabel>
						<Input
							id="confirm"
							name="confirm"
							type="password"
							autoComplete="new-password"
							aria-describedby={mismatch ? "confirm-error" : undefined}
							aria-invalid={mismatch}
							disabled={accept.isPending}
							value={confirm}
							onChange={(e) => setConfirm(e.target.value)}
						/>
						{mismatch && (
							<FieldError id="confirm-error">
								{copy.setup.passwordMismatch}
							</FieldError>
						)}
					</Field>
					{accept.error && (
						<ErrorAlert
							text={linkError(accept.error, copy.join.submitAction)}
						/>
					)}
					<Button
						type="submit"
						size="lg"
						className="w-full"
						disabled={accept.isPending}
					>
						{accept.isPending && <Spinner />}
						{copy.join.button}
					</Button>
				</FieldGroup>
			</form>
		</>
	);
}
