// @vitest-environment node
import { describe, expect, it } from "vitest";
import config from "../../supabase/config.toml?raw";

const templates = import.meta.glob<string>("../../supabase/templates/*.html", {
  query: "?raw",
  import: "default",
  eager: true,
});
const emails = [
  ...config.matchAll(
    /^\[auth\.email\.(?:template|notification)\.(\w+)\]\n(?:enabled = true\n)?subject = "(.+)"\ncontent_path = "(.+)"/gm
  ),
].map(([, type, subject, path]) => ({ type, subject, path }));

describe("Supabase auth emails", () => {
  it("registers the confirmation and recovery emails", () => {
    expect(emails.map((email) => email.type)).toEqual(
      expect.arrayContaining(["confirmation", "recovery"])
    );
  });

  it.each(emails)("$type is branded and complete", ({ type, subject, path }) => {
    const html = templates[path.replace("./", "../../")];

    expect(subject).toContain("Security Trainer");
    expect(html).toContain(`<title>${subject}</title>`);
    expect(html).toContain('<html lang="en"');
    if (type !== "password_changed") {
      expect(html).toMatch(/href="\{\{ \.(?:ConfirmationURL|SiteURL) \}\}/);
    }
  });
});
