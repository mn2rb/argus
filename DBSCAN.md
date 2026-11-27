# DBSCAN Anomaly & Event Clustering

## Role in Argus
Groups similar host telemetry events without pre-specifying cluster count $k$, isolating rare behavior as noise (`-1`).

## Feature Vector ($x_i$)

| Feature | Encoding |
|---|---|
| `event_id` | One-hot |
| `process_path_depth` | Integer (normalized) |
| `cmdline_entropy` | Shannon entropy $\in [0, 8]$ |
| `parent_child_rarity` | $-\log P(\text{child} \mid \text{parent})$ |
| `is_unsigned_binary` | Binary $\{0, 1\}$ |
| `external_dest_port` | Normalized / bucketed |

All features are scaled with `StandardScaler` prior to distance calculation.

## Parameters

- `eps` ($\epsilon$): Maximum neighborhood radius (selected via $k$-distance elbow plot).
- `min_samples`: Minimum points in $\epsilon$-neighborhood to form a core point (typically $2 \times \text{dim}$).
- `metric`: Euclidean or Cosine distance.

## Classification Output

- **Core / Border points (`label >= 0`)**: Benign baseline clusters ($C_0, C_1, \dots, C_m$).
- **Noise points (`label == -1`)**: Anomalous telemetry forwarded as high-weight observation tokens to the HMM.
