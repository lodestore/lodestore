export const users = {
	title: "Users",
	invite: "Invite user",
	lead: "People who can sign in to this server, and what their role lets them do.",
	alone:
		"Only you have access. Invite a second administrator so a lost password doesn't lock everyone out.",
	loadFailed: "Could not load users.",
	columns: {
		user: "User",
		role: "Role",
		status: "Status",
		lastSignIn: "Last sign-in",
		tokens: "Tokens",
		actions: "Actions",
	},
	you: "You",
	never: "Never",
	status: {
		active: "Active",
		invited: (when: string) => `Invited, link expires ${when}`,
		inviteExpired: "Invite link expired",
		reset: (when: string) => `Reset link expires ${when}`,
		resetExpired: "Reset link expired",
		disabled: "Disabled",
	},
	stopped: (n: number) => `${n} stopped`,
	actionsFor: (name: string) => `Actions for ${name}`,
	actions: {
		role: "Change role",
		reset: "Reset password",
		disable: "Disable user",
		enable: "Enable user",
		delete: "Delete user",
		newLink: "Create new link",
		cancelInvite: "Cancel invite",
	},
	enabled: (name: string) => `${name} enabled.`,
	enableAction: "enable the user",
	newLinkAction: "create a new link",
	roles: {
		admin: {
			can: "Everything, including users, repositories and deleting snapshots.",
			cannot: undefined,
		},
		operator: {
			can: "Runs backups, changes policies that keep all snapshots, and restores next to live data.",
			cannot:
				"Can't overwrite live data or delete snapshots. Restoring guests and databases gives root-like access to those servers.",
		},
		viewer: {
			can: "Sees hosts, jobs, snapshots, and the names of files and databases.",
			cannot: "Can't download, restore or change anything.",
		},
	},
	inviteDialog: {
		title: "Invite user",
		body: "You get a link to send them. They choose their own password.",
		username: "Username",
		usernameHint: "They sign in with this name. It can't be changed later.",
		usernameMissing: "Enter a username.",
		role: "Role",
		cancel: "Cancel",
		submit: "Create invite link",
		action: "create the invite link",
	},
	link: {
		title: (name: string) => `Send this link to ${name}`,
		expiry: (date: string) =>
			`It works once and expires on ${date}. Lodestore doesn't send it for you.`,
		warning:
			"Copy it now, it isn't shown again. Anyone who has it can take this account, so send it privately.",
		copy: "Copy link",
		done: "I've copied the link",
	},
} as const;
