import React from 'react';
import { AlertTriangle, RefreshCw } from 'lucide-react';

interface ErrorBoundaryProps {
  children: React.ReactNode;
}

interface ErrorBoundaryState {
  hasError: boolean;
  errorMessage: string;
}

export class ErrorBoundary extends React.Component<ErrorBoundaryProps, ErrorBoundaryState> {
  public constructor(props: ErrorBoundaryProps) {
    super(props);
    this.state = {
      hasError: false,
      errorMessage: '',
    };
  }

  public static getDerivedStateFromError(error: Error): ErrorBoundaryState {
    return {
      hasError: true,
      errorMessage: error?.message || 'An unexpected rendering error occurred.',
    };
  }

  public componentDidCatch(error: Error, info: React.ErrorInfo): void {
    console.error('NETSCOPE UI ErrorBoundary caught:', error, info.componentStack);
  }

  private handleReset = (): void => {
    this.setState({ hasError: false, errorMessage: '' });
  };

  public render(): React.ReactNode {
    if (this.state.hasError) {
      return (
        <div
          role="alert"
          className="panel-card"
          style={{ margin: '24px auto', maxWidth: '560px', padding: '32px' }}
        >
          <div className="empty-state-box" style={{ padding: '8px 0' }}>
            <AlertTriangle size={34} color="var(--color-critical)" />
            <h2 className="empty-state-title">Something went wrong in this view</h2>
            <p className="empty-state-desc">{this.state.errorMessage}</p>
            <button type="button" className="btn btn-primary btn-sm" onClick={this.handleReset}>
              <RefreshCw size={14} />
              <span>Retry View</span>
            </button>
          </div>
        </div>
      );
    }

    return this.props.children;
  }
}
