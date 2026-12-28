import { Check, Copy, TriangleAlert } from "lucide-react";
import { type ReactNode, useEffect, useRef, useState } from "react";
import { CodeBlock } from "@/components/code-block";
import { Alert, AlertDescription } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import {
	DialogFooter,
	DialogHeader,
	DialogTitle,
} from "@/components/ui/dialog";
import { copy } from "@/copy";
import { copyText } from "@/lib/clipboard";

const COPIED_MS = 2000;

/**
 * The body of a dialog that shows a secret once. With `object` the value sits in a
 * code block under the warning; without it the copy button stands beside the value
 * and the warning follows.
 */
export function SecretView({
	title,
	warning,
	value,
	object,
	copyLabel,
	doneLabel,
	onDone,
	hint,
	children,
}: {
	title: string;
	warning: string;
	value: string;
	object?: string;
	copyLabel: string;
	doneLabel: string;
	onDone: () => void;
	/** Under the value. */
	hint?: string;
	/** Above the value. */
	children?: ReactNode;
}) {
	const [copied, setCopied] = useState(false);
	const timer = useRef<ReturnType<typeof setTimeout>>(undefined);
	const valueRef = useRef<HTMLPreElement>(null);

	useEffect(() => () => clearTimeout(timer.current), []);

	async function onCopy() {
		if (!(await copyText(value, valueRef.current))) return;
		setCopied(true);
		clearTimeout(timer.current);
		timer.current = setTimeout(() => setCopied(false), COPIED_MS);
	}

	const alert = (
		<Alert role="status">
			<TriangleAlert aria-hidden className="text-warning" />
			<AlertDescription>{warning}</AlertDescription>
		</Alert>
	);
	const copyButton = (
		<Button type="button" onClick={onCopy}>
			{object === undefined &&
				(copied ? <Check aria-hidden /> : <Copy aria-hidden />)}
			{copied ? copy.common.copied : copyLabel}
		</Button>
	);

	return (
		<>
			<DialogHeader>
				<DialogTitle className="text-2xl wrap-anywhere">{title}</DialogTitle>
			</DialogHeader>
			<div className="flex min-w-0 flex-col gap-4">
				{children}
				{object !== undefined ? (
					<>
						{alert}
						<div data-sensitive>
							<CodeBlock
								text={value}
								object={object}
								className="[&_pre]:text-sm"
							/>
						</div>
					</>
				) : (
					<>
						<div className="flex flex-col gap-2 sm:flex-row sm:items-start">
							<pre
								ref={valueRef}
								data-sensitive
								tabIndex={0}
								className="m-0 min-w-0 flex-1 rounded-md bg-muted p-4 font-mono text-sm wrap-anywhere whitespace-pre-wrap"
							>
								{value}
							</pre>
							{copyButton}
						</div>
						{alert}
					</>
				)}
				{hint && <p className="text-sm text-muted-foreground">{hint}</p>}
			</div>
			<DialogFooter>
				<Button type="button" variant="outline" onClick={onDone}>
					{doneLabel}
				</Button>
				{object !== undefined && copyButton}
			</DialogFooter>
			<span role="status" className="sr-only">
				{copied ? copy.common.copied : ""}
			</span>
		</>
	);
}
