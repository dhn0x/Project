/** @type {import('next').NextConfig} */
const nextConfig = {
  reactStrictMode: true,
  // `npm run build` writes a static site to out/, which the master serves over
  // HTTPS on the same origin as the API (see master --gui-dir).
  output: "export",
  trailingSlash: true,
  images: { unoptimized: true },
};
module.exports = nextConfig;
