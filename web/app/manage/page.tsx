import Link from "next/link";

export default function ManagePage() {
  return (
    <div className="container">
      <div className="page-heading">
        <span className="overline">LOCAL CONFIGURATION</span>
        <h1>Manage protection</h1>
        <p>Choose which Fireblock-owned local configuration to manage.</p>
      </div>
      <div className="action-grid manage-choice-grid">
        <Link href="/manage/hosts" className="action-card">
          <span className="card-number">01 / HOSTS</span><span className="card-arrow">↗</span>
          <h3>Hosts mappings</h3><p>Review and edit domain-to-IP entries in Fireblock’s managed hosts block.</p>
        </Link>
        <Link href="/manage/firewall" className="action-card">
          <span className="card-number">02 / FIREWALL</span><span className="card-arrow">↗</span>
          <h3>Firewall entries</h3><p>Review and edit Fireblock-owned public IP and CIDR block rules.</p>
        </Link>
      </div>
    </div>
  );
}
