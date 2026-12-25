import { Component, type ErrorInfo, type ReactNode } from "react";

interface ErrorBoundaryProps {
  children: ReactNode;
}

interface ErrorBoundaryState {
  hasError: boolean;
  errorMessage: string;
}

export class ErrorBoundary extends Component<ErrorBoundaryProps, ErrorBoundaryState> {
  constructor(props: ErrorBoundaryProps) {
    super(props);
    this.state = {
      hasError: false,
      errorMessage: "",
    };
  }

  static getDerivedStateFromError(error: Error): ErrorBoundaryState {
    const raw = typeof error?.message === "string" ? error.message.trim() : "";
    return {
      hasError: true,
      errorMessage: raw || "An unexpected rendering error occurred.",
    };
  }

  componentDidCatch(error: Error, info: ErrorInfo): void {
    console.error("graft-agent desktop UI crashed:", error, info.componentStack);
  }

  private handleReset = (): void => {
    this.setState({ hasError: false, errorMessage: "" });
  };

  private handleReload = (): void => {
    window.location.reload();
  };

  render(): ReactNode {
    if (!this.state.hasError) {
      return this.props.children;
    }

    return (
      <main className="main" role="alert" aria-live="assertive">
        <div className="main-inner">
          <section className="card">
            <header className="card-header">
              <div className="card-header-copy">
                <h1>Something went wrong</h1>
                <p className="secondary">
                  The desktop interface encountered an unexpected error. Your local agent
                  configuration and background daemon are unaffected.
                </p>
              </div>
            </header>
            <div className="card-body">
              <div className="banner banner--error">
                <div className="banner-body">
                  <span>Renderer crashed while updating this view.</span>
                </div>
              </div>
              <pre className="code-block">{this.state.errorMessage}</pre>
              <p className="muted">
                You can try recovering this view or reload the window to start fresh.
              </p>
            </div>
            <footer className="card-footer">
              <div className="row">
                <button
                  type="button"
                  className="btn btn-primary"
                  onClick={this.handleReset}
                >
                  Try Again
                </button>
                <button
                  type="button"
                  className="btn"
                  onClick={this.handleReload}
                >
                  Reload Window
                </button>
              </div>
            </footer>
          </section>
        </div>
      </main>
    );
  }
}
