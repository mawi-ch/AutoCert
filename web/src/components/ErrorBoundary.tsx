import { Component, type ErrorInfo, type ReactNode } from "react";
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
            <pre className="text-xs font-mono p-3 rounded-lg bg-inset text-rose-700 dark:text-rose-300 whitespace-pre-wrap break-words">
              {this.state.message}
            </pre>
          )}
          <button
            type="button"
            onClick={() => window.location.reload()}
            className="px-4 py-2 rounded-lg bg-accent hover:bg-accent-hover text-white text-sm font-semibold cursor-pointer"
          >
            {translate(lang, "common.reloadPage")}
          </button>
        </div>
      </div>
    );
  }
}
