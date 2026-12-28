import {
	Ban,
	Check,
	Clock,
	KeyRound,
	MoreHorizontal,
	TriangleAlert,
} from "lucide-react";
import type { UserItem } from "@/api/gen/model";
import { initialsOf } from "@/components/app-sidebar";
import { formatRelative, RelativeTime } from "@/components/relative-time";
import { Alert, AlertDescription } from "@/components/ui/alert";
import { Avatar, AvatarFallback } from "@/components/ui/avatar";
import { Button } from "@/components/ui/button";
import {
	DropdownMenu,
	DropdownMenuContent,
	DropdownMenuItem,
	DropdownMenuSeparator,
	DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";
import { Skeleton } from "@/components/ui/skeleton";
import {
	Table,
	TableBody,
	TableCell,
	TableHead,
	TableHeader,
	TableRow,
} from "@/components/ui/table";
import { copy } from "@/copy";
import { cn } from "@/lib/utils";

const text = copy.users;
const WIDE = "hidden @min-[680px]:table-cell";

export type UserAction = keyof typeof text.actions;

/** Groups of menu items; a separator stands between them. */
function menuOf(user: UserItem, you: boolean): UserAction[][] {
	if (you) return [["role"]];
	switch (user.state) {
		case "invited":
			return [["newLink", "role"], ["cancelInvite"]];
		case "reset_pending":
			return [
				["newLink", "role"],
				["disable", "delete"],
			];
		case "disabled":
			return [["enable", "role"], ["delete"]];
		default:
			return [
				["role", "reset"],
				["disable", "delete"],
			];
	}
}

function Status({ user }: { user: UserItem }) {
	const now = new Date();
	const ends = user.link_expires_at;
	const left =
		ends != null && ends > now.getTime()
			? formatRelative(new Date(ends), now, "always")
			: undefined;
	const [Icon, label, tone, iconTone] =
		user.state === "disabled"
			? [Ban, text.status.disabled, "text-muted-foreground"]
			: user.state === "active"
				? [Check, text.status.active, undefined, "text-success"]
				: left === undefined
					? [
							TriangleAlert,
							user.state === "invited"
								? text.status.inviteExpired
								: text.status.resetExpired,
							"text-warning",
						]
					: user.state === "invited"
						? [Clock, text.status.invited(left)]
						: [KeyRound, text.status.reset(left)];
	return (
		<span className={cn("flex items-start gap-2", tone)}>
			<Icon aria-hidden className={cn("mt-1 size-4 shrink-0", iconTone)} />
			{label}
		</span>
	);
}

function RowActions({
	user,
	you,
	onAction,
}: {
	user: UserItem;
	you: boolean;
	onAction: (action: UserAction, user: UserItem) => void;
}) {
	return (
		<DropdownMenu modal={false}>
			<DropdownMenuTrigger asChild>
				<Button
					variant="outline"
					size="icon"
					data-user-actions={user.id}
					aria-label={text.actionsFor(user.username)}
				>
					<MoreHorizontal aria-hidden />
				</Button>
			</DropdownMenuTrigger>
			<DropdownMenuContent align="end" className="min-w-48">
				{menuOf(user, you).map((group, index) => [
					index > 0 && <DropdownMenuSeparator key={`${group[0]}-line`} />,
					...group.map((action) => (
						<DropdownMenuItem
							key={action}
							variant={
								action === "delete" || action === "cancelInvite"
									? "destructive"
									: "default"
							}
							onSelect={() => onAction(action, user)}
						>
							{text.actions[action]}
						</DropdownMenuItem>
					)),
				])}
			</DropdownMenuContent>
		</DropdownMenu>
	);
}

function SkeletonRows() {
	return Array.from({ length: 5 }, (_, i) => (
		<TableRow key={i} aria-hidden data-testid="skeleton-row" className="h-16">
			<TableCell className="px-4">
				<Skeleton className="h-8 w-40" />
			</TableCell>
			<TableCell className={cn("px-4", WIDE)}>
				<Skeleton className="h-5 w-20" />
			</TableCell>
			<TableCell className={cn("px-4", WIDE)}>
				<Skeleton className="h-5 w-32" />
			</TableCell>
			<TableCell className={cn("px-4", WIDE)}>
				<Skeleton className="h-5 w-24" />
			</TableCell>
			<TableCell className={cn("px-4", WIDE)}>
				<Skeleton className="ml-auto h-5 w-8" />
			</TableCell>
			<TableCell className="px-4">
				<Skeleton className="size-10" />
			</TableCell>
		</TableRow>
	));
}

export function UsersTable({
	users,
	me,
	isError,
	onRetry,
	onAction,
}: {
	users?: UserItem[];
	/** The signed-in name. */
	me?: string;
	isError: boolean;
	onRetry: () => void;
	/** Absent when the role cannot change users. */
	onAction?: (action: UserAction, user: UserItem) => void;
}) {
	return (
		<div className="flex flex-col gap-4">
			{isError && (
				<Alert variant="destructive" role="alert">
					<AlertDescription className="flex items-center justify-between gap-4">
						{text.loadFailed}
						<Button type="button" variant="outline" size="sm" onClick={onRetry}>
							{copy.errors.retry}
						</Button>
					</AlertDescription>
				</Alert>
			)}
			{(users !== undefined || !isError) && (
				<div className="@container overflow-hidden rounded-lg border bg-card">
					<Table>
						<TableHeader className="bg-muted">
							<TableRow>
								<TableHead className="px-4">{text.columns.user}</TableHead>
								<TableHead className={cn("px-4", WIDE)}>
									{text.columns.role}
								</TableHead>
								<TableHead className={cn("px-4", WIDE)}>
									{text.columns.status}
								</TableHead>
								<TableHead className={cn("px-4", WIDE)}>
									{text.columns.lastSignIn}
								</TableHead>
								<TableHead className={cn("px-4 text-right", WIDE)}>
									{text.columns.tokens}
								</TableHead>
								<TableHead className="w-16 px-4">
									<span className="sr-only">{text.columns.actions}</span>
								</TableHead>
							</TableRow>
						</TableHeader>
						<TableBody>
							{users === undefined ? (
								<SkeletonRows />
							) : (
								users.map((user) => {
									const you = user.username === me;
									const off = user.state === "disabled";
									const role = user.role
										? copy.user.roles[user.role]
										: copy.common.dash;
									return (
										<TableRow
											key={user.id}
											data-user-row={user.id}
											tabIndex={-1}
											className="h-16 outline-none focus-visible:ring-2 focus-visible:ring-ring focus-visible:ring-inset"
										>
											<TableCell className="px-4 whitespace-normal">
												<div className="flex items-center gap-4">
													<Avatar aria-hidden>
														<AvatarFallback
															className={cn(
																"text-sm font-semibold",
																!off && "bg-primary-subtle text-primary-strong",
															)}
														>
															{initialsOf(user.username)}
														</AvatarFallback>
													</Avatar>
													<div className="min-w-28">
														<div
															className={cn(
																"text-base font-semibold wrap-anywhere",
																off && "text-muted-foreground",
															)}
														>
															{user.username}
														</div>
														{you && (
															<div className="text-muted-foreground">
																{text.you}
															</div>
														)}
														<div className="@min-[680px]:hidden">
															<div className="text-muted-foreground">
																{role}
															</div>
															<Status user={user} />
														</div>
													</div>
												</div>
											</TableCell>
											<TableCell className={cn("px-4", WIDE)}>{role}</TableCell>
											<TableCell className={cn("px-4 whitespace-normal", WIDE)}>
												<Status user={user} />
											</TableCell>
											<TableCell className={cn("px-4 whitespace-normal", WIDE)}>
												{user.last_sign_in_at != null ? (
													<RelativeTime
														value={new Date(user.last_sign_in_at)}
													/>
												) : (
													<span className="text-muted-foreground">
														{text.never}
													</span>
												)}
											</TableCell>
											<TableCell
												className={cn("px-4 text-right tabular-nums", WIDE)}
											>
												{off ? text.stopped(user.api_tokens) : user.api_tokens}
											</TableCell>
											<TableCell className="px-4">
												{onAction && (
													<RowActions
														user={user}
														you={you}
														onAction={onAction}
													/>
												)}
											</TableCell>
										</TableRow>
									);
								})
							)}
						</TableBody>
					</Table>
				</div>
			)}
			{users?.length === 1 && (
				<p className="text-sm text-muted-foreground">{text.alone}</p>
			)}
		</div>
	);
}
