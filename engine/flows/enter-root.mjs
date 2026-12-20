// SPDX-License-Identifier: GPL-3.0-only
export async function enterRoot(root) {
  let feedback = ''
  for (;;) {
    const proposal = await root.design(feedback)
    const review = await root.review(proposal)
    if (review.verdict === 'APPROVE') return
    feedback = review.reason
  }
}
