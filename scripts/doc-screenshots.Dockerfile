# SPDX-License-Identifier: GPL-3.0-or-later
FROM mcr.microsoft.com/playwright:v1.65.2-noble@sha256:3f936b2fe433744e8e63bb238a2659b9eb1fdd201d7aa65e4c43f2a84726f97c
WORKDIR /opt/qa
COPY package.json package-lock.json ./
RUN npm ci --ignore-scripts --no-audit --no-fund
ENV NODE_PATH=/opt/qa/node_modules
