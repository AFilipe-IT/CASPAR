# acme-api — internal orders service
FROM node:slim

WORKDIR /app
COPY app/package.json ./
RUN npm install --omit=dev

COPY app/ ./
EXPOSE 3000
CMD ["node", "server.js"]
