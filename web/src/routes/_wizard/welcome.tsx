import { createFileRoute, redirect } from "@tanstack/react-router";
import { WizardLayout } from "@/components/layout/wizard-layout";
import { NoAccess } from "@/components/no-access";
import { parseStep, type Step } from "@/components/wizard/draft";
import { RepositoryWizard } from "@/components/wizard/repository-wizard";
import { copy } from "@/copy";
import { holds, repositoriesQuery, sessionQuery, useCan } from "@/lib/session";

export const Route = createFileRoute("/_wizard/welcome")({
	validateSearch: (search: Record<string, unknown>): { step?: Step } => {
		const step = parseStep(search.step);
		return step ? { step } : {};
	},
	beforeLoad: async ({ context: { queryClient }, search }) => {
		// Without the right the page explains itself instead of redirecting.
		const session = queryClient.getQueryData(sessionQuery.queryKey);
		if (search.step === "host" || !holds(session, "repos:write")) return;
		const repositories = await queryClient.ensureQueryData(repositoriesQuery);
		if (repositories.length > 0) throw redirect({ to: "/hosts" });
	},
	component: Welcome,
});

function Welcome() {
	const { step } = Route.useSearch();
	const can = useCan();
	// The wizard is not mounted without the right, so no draft is started.
	if (can("repos:write")) {
		return <RepositoryWizard mode="welcome" step={step} />;
	}
	return (
		<WizardLayout
			mode="welcome"
			steps={copy.wizard.steps.map((title, i) => ({
				title,
				description: copy.wizard.stepDescriptions[i],
			}))}
			current={0}
		>
			<div className="flex flex-col gap-8">
				<h1 data-page-title className="text-2xl font-semibold outline-none">
					{copy.wizard.title}
				</h1>
				<NoAccess scope="repos:write" />
			</div>
		</WizardLayout>
	);
}
