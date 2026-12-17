import { Component, type ErrorInfo, type ReactNode } from "react";
import { Button } from "./ui/Button";
import { currentLang, translate } from "../i18n";

interface Props {
  children: ReactNode;
}

interface State {
  hasError: boolean;
  message: string;
}

/** Top-level error boundary preventing blank screens on unexpected UI exceptions. */
export class ErrorBoundary extends Component<Props, State> {
  state: State = { hasError: false, message: "" };

  static getDerivedStateFromError(error: Error): State {
    return { hasError: true, message: error?.message || "" };
  }

  componentDidCatch(error: Error, info: ErrorInfo) {
    console.error("Unhandled UI error:", error, info.componentStack);
  }

  render() {
    if (!this.state.hasError) {
      return this.props.children;
    }
    const lang = currentLang();
    return (
      <div
        role="alert"
        className="min-h-screen flex items-center justify-center p-6 bg-inset text-ink"
      >
        <div className="max-w-md w-full rounded-xl border border-line bg-surface p-6 shadow-lg space-y-4">
          <h1 className="text-lg font-bold">{translate(lang, "common.unexpectedErrorTitle")}</h1>
          <p className="text-sm text-ink-muted">
            {translate(lang, "common.unexpectedErrorHint")}
          </p>
          {this.state.message && (
            <pre className="text-xs font-mono p-3 rounded-lg bg-inset text-bad-ink whitespace-pre-wrap break-words">
              {this.state.message}
            </pre>
          )}
          <Button
            variant="primary"
            size="md"
            type="button"
            onClick={() => window.location.reload()}
          >
            {translate(lang, "common.reloadPage")}
          </Button>
        </div>
      </div>
    );
  }
}
