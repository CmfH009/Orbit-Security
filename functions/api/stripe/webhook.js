// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Orbit-Commercial
// SPDX-FileCopyrightText: 2026 Carson (CmfH009)
import { handleStripeWebhook } from "../../../infra/cloudflare_worker_edge_headers.js";

export async function onRequest(context) {
  return handleStripeWebhook(context.request, context.env, context);
}
