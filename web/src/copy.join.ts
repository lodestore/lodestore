import type { UserRole } from "@/api/gen/model";

const roles: Record<UserRole, [name: string, gives: string]> = {
	admin: [
		"an administrator",
		"You can do everything, including managing users and repositories and deleting snapshots.",
	],
	operator: [
		"an operator",
		"You can run backups, change policies that keep all snapshots, and restore next to live data.",
	],
	viewer: [
		"a viewer",
		"You can see hosts, jobs and snapshots, but not download or restore.",
	],
};

export const join = {
	inviteTitle: (username: string) => `Join Lodestore as ${username}`,
	inviteLead: (inviter: string, role: UserRole) => {
		const [name, gives] = roles[role];
		const invited = inviter ? `${inviter} invited you` : "You are invited";
		return `${invited} as ${name}. ${gives}`;
	},
	resetTitle: "Set a new password",
	resetLead: (username: string, host: string) => `For ${username} on ${host}.`,
	button: "Set password and sign in",
	brokenTitle: "This link doesn't work",
	brokenLead:
		"It was already used, has expired or was withdrawn. Ask an administrator of this server for a new one.",
	toSignIn: "Go to sign in",
	checkAction: "check the link",
	submitAction: "set the password",
} as const;
