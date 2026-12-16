export default function HomePage() {
  const projectUrl = process.env.NEXT_PUBLIC_SUPABASE_URL ?? "https://example.invalid";

  return (
    <main>
      <h1>Workspace Portal</h1>
      <p>Configured endpoint: {projectUrl}</p>
    </main>
  );
}
