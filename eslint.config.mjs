
import security from "eslint-plugin-security";

export default [
  {
    ignores: ["node_modules/**"]
  },
  {
    files: ["**/*.js"],
    ...security.configs.recommended
  }
];
