import { dirname } from "node:path";
import { fileURLToPath } from "node:url";

/** @type {import('next').NextConfig} */
const nextConfig = {
  reactStrictMode: true,
  // This directory is the project root, also when it sits inside another repository.
  turbopack: { root: dirname(fileURLToPath(import.meta.url)) },
};

export default nextConfig;
