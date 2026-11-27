# Hidden Markov Model (HMM) Kill-Chain Tracking

## Role in Argus
Tracks latent attacker progression per host/process tree over discrete observation sequences $O = (o_1, o_2, \dots, o_T)$ produced by Sysmon + DBSCAN labels.

## Model Definition $\lambda = (A, B, \pi)$

- **Hidden States ($S$)**:
  1. `S0`: Benign
  2. `S1`: Initial Execution
  3. `S2`: Persistence / Privilege Escalation
  4. `S3`: Credential Access / Discovery
  5. `S4`: Lateral Movement / Exfiltration

- **Observations ($O$)**: Discrete tokens combining `(Sysmon EventID, DBSCAN cluster/anomaly flag)`.
- **Transition Matrix ($A$)**: $A_{ij} = P(q_{t+1} = S_j \mid q_t = S_i)$, biased toward forward kill-chain progression.
- **Emission Matrix ($B$)**: $B_{jk} = P(o_t = v_k \mid q_t = S_j)$.
- **Initial Distribution ($\pi$)**: $\pi = [0.99, 0.01, 0, 0, 0]$.

## Inference & Scoring

- **Viterbi Algorithm**: Decodes most likely state sequence $Q^* = \arg\max_Q P(Q \mid O, \lambda)$.
- **Forward Algorithm**: Computes sequence likelihood $P(O \mid \lambda)$ and posterior compromise probability $P(q_T \neq \text{S0} \mid O, \lambda)$.
- **Alert Trigger**: Raised when $P(q_T \in \{\text{S3}, \text{S4}\} \mid O, \lambda) > \tau$.
