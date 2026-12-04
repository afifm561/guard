import { expect, it, vi } from "vitest";
import { createMailer } from "../email/mailer";
import { type Decision, LocalLimiter, type Rule } from "./gcra";
import { limitRecipients } from "./index";

const getByName = vi.hoisted(() =>
	vi.fn<(name: string) => { consume: (rules: Rule[]) => Decision }>(),
);

vi.mock("cloudflare:workers", () => ({
	env: { RATE_LIMITER: { getByName } },
	DurableObject: class {},
}));

it("reports recipient throttling without calling the provider after the allowance runs out", async () => {
	const limiter = new LocalLimiter();
	getByName.mockImplementation((name) => ({
		consume: (rules) => limiter.consume(name, rules, 1_000),
	}));
	const provider = vi.fn(async () => ({ messageId: "accepted" }));
	const mailer = limitRecipients(
		createMailer({ send: provider } as unknown as SendEmail, "guard@example.test"),
	);
	expect(mailer).toBeDefined();
	const email = { to: "maya@example.test", subject: "Notice", text: "Hello", html: "<p>Hello</p>" };
	const warned = vi.spyOn(console, "warn").mockImplementation(() => undefined);
	try {
		for (let sent = 0; sent < 5; sent++) {
			await expect(mailer?.send(email)).resolves.toBeUndefined();
		}
		await expect(mailer?.send({ ...email, to: " MAYA@example.test " })).resolves.toBe("suppressed");
		expect(provider).toHaveBeenCalledTimes(5);
		expect(warned).toHaveBeenCalledTimes(1);
	} finally {
		warned.mockRestore();
	}
});
