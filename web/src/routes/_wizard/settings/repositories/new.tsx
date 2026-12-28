import { createFileRoute } from "@tanstack/react-router";
import { WizardLayout } from "@/components/layout/wizard-layout";
import { NoAccess } from "@/components/no-access";
import { parseStep, type Step } from "@/components/wizard/draft";
import { RepositoryWizard } from "@/components/wizard/repository-wizard";
import { copy } from "@/copy";
import { useCan } from "@/lib/session";

export const Route = createFileRoute("/_wizard/settings/repositories/new")({
	validateSearch: (search: Record<string, unknown>): { step?: Step } => {
		const step = parseStep(search.step);
		return step ? { step } : {};
	},
	component: NewRepository,
});

function NewRepository() {
	const { step } = Route.useSearch();
	const can = useCan();
	// The wizard is not mounted without the right, so no draft is started.
	if (can("repos:write")) {
		return <RepositoryWizard mode="settings" step={step} />;
	}
	return (
		<WizardLayout
			mode="settings"
			steps={copy.wizard.steps.slice(0, 4).map((title, i) => ({
				title,
				description: copy.wizard.stepDescriptions[i],
			}))}
			current={0}
		>
			<div className="flex flex-col gap-8">
				<h1 data-page-title className="text-2xl font-semibold outline-none">
					{copy.wizard.newTitle}
				</h1>
				<NoAccess scope="repos:write" />
			</div>
		</WizardLayout>
	);
}
