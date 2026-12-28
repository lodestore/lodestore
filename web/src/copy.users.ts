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
	roleDialog: {
		title: (name: string) => `Change role for ${name}`,
		body: "Takes effect on their next request.",
		role: "Role",
		submit: (role?: string) =>
			role ? `Change to ${role.toLowerCase()}` : "Change role",
		action: "change the role",
		a: { admin: "an admin", operator: "an operator", viewer: "a viewer" },
		tokens: (n: number, aRole: string) =>
			`${n} API ${n === 1 ? "token loses" : "tokens lose"} the permissions ${aRole} doesn't have`,
		running: "Jobs already running continue",
		restores: (aRole: string) =>
			`Restores that haven't started are cancelled if ${aRole} can't start them`,
		link: "The current link stops working. Create a new one after this.",
	},
	lastAdmin: {
		title: "You are the only administrator",
		body: "Make someone else an administrator first. Otherwise nobody could manage this server.",
		close: "Close",
	},
	cancel: "Cancel",
	restoresCancelled: "Restores that haven't started are cancelled",
	resetDialog: {
		title: (name: string) => `Reset the password of ${name}?`,
		signedOut: "Signed out everywhere, and the old password stops working now",
		link: "You get a one-time link that works for 24 hours",
		tokens: (n: number) =>
			`${n} API ${n === 1 ? "token keeps" : "tokens keep"} working`,
		stays:
			"Queued restores and unused join tokens stay. Disable the user to stop them.",
		confirm: "Create reset link",
		action: "create the reset link",
	},
	disableDialog: {
		title: (name: string) => `Disable ${name}?`,
		body: "You can enable them again at any time.",
		signedOut: "Signed out everywhere, can't sign in",
		tokens: (n: number) =>
			`${n} API ${n === 1 ? "token stops" : "tokens stop"} working until you enable them`,
		confirm: "Disable user",
		action: "disable the user",
	},
	deleteDialog: {
		title: (name: string) => `Delete ${name}?`,
		body: "This can't be undone.",
		tokens: (n: number) =>
			`${n} API ${n === 1 ? "token is" : "tokens are"} revoked`,
		lastUsed: (when: string) => `last used ${when}`,
		neverUsed: "never used",
		more: (n: number) => `and ${n} more`,
		stays: "Policies, jobs and snapshots stay",
		confirm: "Delete user",
		action: "delete the user",
	},
	cancelDialog: {
		title: (name: string) => `Cancel the invite for ${name}?`,
		body: "This can't be undone.",
		link: "The invite link stops working",
		name: "You can invite this name again",
		keep: "Keep invite",
		confirm: "Cancel invite",
		action: "cancel the invite",
	},
} as const;
