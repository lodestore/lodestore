import { UserRole } from "@/api/gen/model";
import { OptionRow } from "@/components/option-row";
import { RadioGroup } from "@/components/ui/radio-group";
import { copy } from "@/copy";

const ROLES = Object.values(UserRole);

export function RoleOptions({
	value,
	onChange,
	...label
}: {
	value: UserRole | "";
	onChange: (role: UserRole) => void;
	"aria-label"?: string;
	"aria-labelledby"?: string;
}) {
	return (
		<RadioGroup
			{...label}
			value={value}
			onValueChange={(next) => onChange(next as UserRole)}
			className="gap-2"
		>
			{ROLES.map((role) => {
				const { can, cannot } = copy.users.roles[role];
				return (
					<OptionRow
						key={role}
						id={`role-${role}`}
						value={role}
						title={copy.user.roles[role]}
						hint={
							<>
								<span className="block text-foreground">{can}</span>
								{cannot && <span className="block">{cannot}</span>}
							</>
						}
					/>
				);
			})}
		</RadioGroup>
	);
}
