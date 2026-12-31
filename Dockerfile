FROM node:22-slim

WORKDIR /app

# Copy package manifests first for better Docker layer caching
COPY package.json ./

# Install dependencies (this project uses bun.lock rather than package-lock.json)
RUN npm install --legacy-peer-deps

# Copy application source
COPY . .

# Build frontend production bundle into dist/
RUN npm run build

# Ensure SQLite instance directory exists
RUN mkdir -p /app/instance

ENV NODE_ENV=production
ENV PORT=8080

EXPOSE 8080

CMD ["node", "server.ts"]
