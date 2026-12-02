import { Navigate, Route, Routes } from "react-router-dom";
import Layout from "./components/Layout";
import AiAnalyst from "./pages/AiAnalyst";
import AttackSurface from "./pages/AttackSurface";
import Dashboard from "./pages/Dashboard";
import FindingsExplorer from "./pages/FindingsExplorer";
import FindingDetail from "./pages/FindingDetail";
import Integrations from "./pages/Integrations";
import LiveMonitor from "./pages/LiveMonitor";
import Monitoring from "./pages/Monitoring";
import NewScan from "./pages/NewScan";
import Remediation from "./pages/Remediation";
import Reports from "./pages/Reports";
import ScanDetail from "./pages/ScanDetail";
import ScanHistory from "./pages/ScanHistory";
import Settings from "./pages/Settings";

export default function App() {
  return (
    <Routes>
      <Route element={<Layout />}>
        <Route index element={<Dashboard />} />
        <Route path="scan/new" element={<NewScan />} />
        <Route path="scans" element={<ScanHistory />} />
        <Route path="scans/:scanId" element={<ScanDetail />} />
        <Route path="live-monitor" element={<LiveMonitor />} />
        <Route path="findings" element={<FindingsExplorer />} />
        <Route path="findings/:findingId" element={<FindingDetail />} />
        <Route path="attack-surface" element={<AttackSurface />} />
        <Route path="ai-analyst" element={<AiAnalyst />} />
        <Route path="remediation" element={<Remediation />} />
        <Route path="monitoring" element={<Monitoring />} />
        <Route path="reports" element={<Reports />} />
        <Route path="integrations" element={<Integrations />} />
        <Route path="settings" element={<Settings />} />
        <Route path="*" element={<Navigate to="/" replace />} />
      </Route>
    </Routes>
  );
}
