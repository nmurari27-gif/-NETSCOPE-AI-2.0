import React from 'react';
import { LucideIcon, ArrowUpRight, ArrowDownRight } from 'lucide-react';

interface MetricCardProps {
  label: string;
  value: string | number;
  icon: LucideIcon;
  trend?: {
    direction: 'up' | 'down' | 'neutral';
    text: string;
  };
  subtitle?: string;
  loading?: boolean;
}

export const MetricCard: React.FC<MetricCardProps> = ({
  label,
  value,
  icon: Icon,
  trend,
  subtitle,
  loading = false,
}) => {
  return (
    <div className="metric-card">
      <div className="metric-icon-box">
        <Icon size={22} />
      </div>
      <div className="metric-content">
        <span className="metric-label">{label}</span>
        <div className="metric-value-row">
          <span className="metric-value">
            {loading ? '...' : value !== undefined && value !== null && value !== '' ? value : '--'}
          </span>
          {trend && !loading && (
            <span className={`metric-trend ${trend.direction}`}>
              {trend.direction === 'up' && <ArrowUpRight size={13} />}
              {trend.direction === 'down' && <ArrowDownRight size={13} />}
              {trend.text}
            </span>
          )}
        </div>
        {subtitle && (
          <span className="form-hint" style={{ marginTop: '2px' }}>
            {subtitle}
          </span>
        )}
      </div>
    </div>
  );
};
