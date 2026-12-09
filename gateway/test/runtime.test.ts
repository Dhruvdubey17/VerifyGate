// The gateway ships as .ts files that Node runs directly, so Node must strip the types itself.
import assert from "node:assert/strict";
import { test } from "node:test";

test("this Node runs TypeScript by stripping types", () => {
  assert.equal(process.features.typescript, "strip");
});
