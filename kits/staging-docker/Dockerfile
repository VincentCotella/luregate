# Image isolée pour le service leurre Luregate (0 dépendance runtime)
# Note : en production, épingler l'image de base par digest SHA256.
FROM node:22-slim AS build
WORKDIR /app
COPY package.json package-lock.json tsconfig.base.json tsconfig.json ./
COPY packages/decoy/package.json packages/decoy/tsconfig.json ./packages/decoy/
COPY packages/decoy/src ./packages/decoy/src
RUN npm ci --workspace=@luregate/decoy --include=dev \
 && npx tsc -p packages/decoy/tsconfig.json

FROM node:22-slim
WORKDIR /app
ENV NODE_ENV=production
ENV HOST=0.0.0.0
ENV PORT=4040
COPY --from=build /app/packages/decoy/package.json ./
COPY --from=build /app/packages/decoy/dist ./dist
USER node
EXPOSE 4040
CMD ["node", "dist/bin.js"]
