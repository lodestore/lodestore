import { createFileRoute, Link } from "@tanstack/react-router";
import { useListRepositories } from "@/api/gen/endpoints";
import { ScopeGate } from "@/components/no-access";
import { PolicyEditor } from "@/components/policies/policy-editor";
import {
	BLANK_LABEL,
	BLANK_LIMITS,
	BLANK_RETENTION,
	BLANK_SCHEDULE,
	BLANK_SOURCE,
	type PolicyDraft,
} from "@/components/policies/policy-form";
import {
	Breadcrumb,
	BreadcrumbItem,
	BreadcrumbLink,
	BreadcrumbList,
	BreadcrumbPage,
	BreadcrumbSeparator,
} from "@/components/ui/breadcrumb";
import { Skeleton } from "@/components/ui/skeleton";
import { copy } from "@/copy";

export const Route = createFileRoute("/_app/policies/new")({
	component: NewPolicyPage,
});

function quickstart(repository: string): PolicyDraft {
	return {
		name: "etc-and-home",
		repository,
		hostMode: "labels",
		labels: [BLANK_LABEL],
		hosts: [],
		paths: ["/etc", "/home"],
		exclude: "**/.cache\n**/node_modules",
		oneFileSystem: false,
		excludeCaches: false,
		source: BLANK_SOURCE,
		schedule: BLANK_SCHEDULE,
		retention: BLANK_RETENTION,
		limits: BLANK_LIMITS,
		before: [],
		after: [],
	};
}

function NewPolicy() {
	const repos = useListRepositories().data;
	return repos ? (
		<PolicyEditor
			starter={quickstart(repos.length === 1 ? repos[0].name : "")}
			repositories={repos}
		/>
	) : (
		<Skeleton className="h-96 w-full" />
	);
}

function NewPolicyPage() {
	return (
		<div className="flex flex-col gap-6 pb-8">
			<Breadcrumb>
				<BreadcrumbList>
					<BreadcrumbItem>
						<BreadcrumbLink asChild>
							<Link to="/policies">{copy.policies.title}</Link>
						</BreadcrumbLink>
					</BreadcrumbItem>
					<BreadcrumbSeparator />
					<BreadcrumbItem>
						<BreadcrumbPage>{copy.policies.newTitle}</BreadcrumbPage>
					</BreadcrumbItem>
				</BreadcrumbList>
			</Breadcrumb>
			<h1 data-page-title className="text-2xl font-semibold">
				{copy.policies.newTitle}
			</h1>
			<ScopeGate scope="policies:write">
				<NewPolicy />
			</ScopeGate>
		</div>
	);
}
