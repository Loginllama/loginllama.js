import tsParser from "@typescript-eslint/parser";
import tsPlugin from "@typescript-eslint/eslint-plugin";

// ponytail: recommended rules only, no type-aware linting. Add type-checked rules when they earn their CI time.
export default [
  {
    files: ["src/**/*.ts"],
    languageOptions: { parser: tsParser },
    plugins: { "@typescript-eslint": tsPlugin },
    rules: {
      ...tsPlugin.configs.recommended.rules,
      // The SDK takes untyped JSON payloads from the API; banning `any` here is noise.
      "@typescript-eslint/no-explicit-any": "off",
    },
  },
];
