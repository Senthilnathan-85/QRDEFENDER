import { Activity, BarChart3 } from 'lucide-react';
import {
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  Pie,
  PieChart,
  PolarAngleAxis,
  RadialBar,
  RadialBarChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';

function getRiskColor(score) {
  if (score >= 71) return '#dc2626';
  if (score >= 31) return '#d97706';
  return '#16a34a';
}

export default function DashboardCharts({ scans, counts }) {
  const distribution = [
    { name: 'Safe', value: counts.safe, color: '#16a34a' },
    { name: 'Suspicious', value: counts.suspicious, color: '#d97706' },
    { name: 'Malicious', value: counts.malicious, color: '#dc2626' },
    { name: 'Unverified', value: counts.unverified, color: '#64748b' },
  ];
  const riskTrend = scans
    .filter((scan) => scan.url && Number.isFinite(Number(scan.riskAssessment?.risk_score)))
    .slice(0, 7)
    .reverse()
    .map((scan, index) => {
      const date = new Date(scan.scannedAt);
      return {
        label: Number.isNaN(date.getTime())
          ? `Scan ${index + 1}`
          : date.toLocaleDateString(undefined, { month: 'short', day: 'numeric' }),
        score: Number(scan.riskAssessment.risk_score),
      };
    });
  const averageRisk = counts.averageRisk;
  const gaugeValue = averageRisk ?? 0;

  return (
    <section className="dashboard-charts" aria-label="Scan analytics charts">
      <article className="panel chart-panel">
        <div className="panel-heading">
          <div>
            <p className="eyebrow">CLASSIFICATIONS</p>
            <h2>Scan distribution</h2>
          </div>
          <span className="heading-icon"><BarChart3 size={18} /></span>
        </div>
        {scans.length ? (
          <>
            <div className="chart-container">
              <ResponsiveContainer width="100%" height="100%">
                <PieChart>
                  <Pie data={distribution} dataKey="value" nameKey="name" innerRadius="58%" outerRadius="84%" paddingAngle={2}>
                    {distribution.map((item) => <Cell key={item.name} fill={item.color} />)}
                  </Pie>
                  <Tooltip formatter={(value, name) => [value, name]} />
                </PieChart>
              </ResponsiveContainer>
            </div>
            <div className="chart-legend">
              {distribution.map((item) => (
                <span key={item.name}>
                  <i style={{ backgroundColor: item.color }} />
                  {item.name} <strong>{item.value}</strong>
                </span>
              ))}
            </div>
          </>
        ) : <p className="chart-empty">Scan a QR code or URL to see classification data.</p>}
      </article>

      <article className="panel chart-panel">
        <div className="panel-heading">
          <div>
            <p className="eyebrow">ASSESSED DESTINATIONS</p>
            <h2>Recent risk scores</h2>
          </div>
          <span className="heading-icon"><Activity size={18} /></span>
        </div>
        {riskTrend.length ? (
          <div className="chart-container">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={riskTrend} margin={{ top: 12, right: 8, left: -18, bottom: 0 }}>
                <CartesianGrid stroke="var(--border)" strokeDasharray="3 3" />
                <XAxis dataKey="label" tick={{ fill: 'var(--muted)', fontSize: 10 }} />
                <YAxis domain={[0, 100]} tick={{ fill: 'var(--muted)', fontSize: 10 }} />
                <Tooltip formatter={(value) => [`${value}%`, 'Risk score']} />
                <Bar dataKey="score" name="Risk score" radius={[4, 4, 0, 0]}>
                  {riskTrend.map((item) => <Cell key={`${item.label}-${item.score}`} fill={getRiskColor(item.score)} />)}
                </Bar>
              </BarChart>
            </ResponsiveContainer>
          </div>
        ) : <p className="chart-empty">URL risk scores will appear after assessment.</p>}
      </article>

      <article className="panel chart-panel">
        <div className="panel-heading">
          <div>
            <p className="eyebrow">OVERALL RISK</p>
            <h2>Average risk gauge</h2>
          </div>
          <span className="heading-icon"><Activity size={18} /></span>
        </div>
        <div
          className="risk-gauge-container"
          role="img"
          aria-label={averageRisk === null ? 'No assessed URL risk scores yet' : `Average risk score ${averageRisk} percent`}
        >
          <ResponsiveContainer width="100%" height="100%">
            <RadialBarChart
              data={[{ name: 'Average risk', value: gaugeValue }]}
              cx="50%"
              cy="82%"
              innerRadius="68%"
              outerRadius="92%"
              startAngle={180}
              endAngle={0}
              barSize={16}
            >
              <PolarAngleAxis type="number" domain={[0, 100]} tick={false} angleAxisId={0} />
              <RadialBar dataKey="value" fill={getRiskColor(gaugeValue)} background cornerRadius={10} angleAxisId={0} />
              <Tooltip formatter={(value) => [`${value}%`, 'Average risk']} />
            </RadialBarChart>
          </ResponsiveContainer>
          <div className="risk-gauge-center">
            <strong style={{ color: getRiskColor(gaugeValue) }}>{averageRisk === null ? '—' : `${averageRisk}%`}</strong>
            <span>{averageRisk === null ? 'No assessments' : 'Average risk'}</span>
          </div>
        </div>
      </article>
    </section>
  );
}
