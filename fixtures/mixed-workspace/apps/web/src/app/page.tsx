export default function DashboardPage() {
  const apiBaseUrl = process.env.NEXT_PUBLIC_API_BASE_URL ?? "http://127.0.0.1:8080";

  return (
    <main>
      <h1>Mixed Workspace Web</h1>
      <p>API endpoint: {apiBaseUrl}</p>
    </main>
  );
}
