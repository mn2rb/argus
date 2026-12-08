"""Optional PyTorch kernels for CUDA training."""

import numpy as np


def require_cuda():
    try:
        import torch
    except ImportError as error:
        raise RuntimeError("Install a CUDA-enabled PyTorch build to use CUDA training.") from error
    if torch.version.cuda is None or not torch.cuda.is_available():
        raise RuntimeError("CUDA training requires a CUDA-enabled PyTorch build and a visible NVIDIA GPU.")
    return torch


def hmm_batches(torch, sequences, device):
    """Pack similar-length sequences together to limit padding."""
    ordered = sorted(sequences, key=len)
    for offset in range(0, len(ordered), 128):
        group = ordered[offset:offset + 128]
        values = np.zeros((len(group), len(group[-1])), dtype=np.int64)
        lengths = np.array([len(sequence) for sequence in group])
        for row, sequence in zip(values, group):
            row[:len(sequence)] = sequence
        tokens = torch.as_tensor(values, device=device)
        mask = torch.arange(tokens.shape[1], device=device) < torch.as_tensor(lengths, device=device)[:, None]
        yield tokens, mask


def hmm_expectations(torch, batches, start, transition, emission, smoothing):
    """Run a batched scaled forward–backward pass and accumulate expected counts."""
    initial_counts = torch.full_like(start, smoothing)
    transition_counts = torch.full_like(transition, smoothing)
    emission_counts = torch.full_like(emission, smoothing)
    likelihood = start.new_zeros(())
    for tokens, mask in batches:
        probabilities = emission.T[tokens]
        forward = torch.empty_like(probabilities)
        scales = torch.ones_like(probabilities[:, :, 0])
        values = start * probabilities[:, 0]
        scales[:, 0] = values.sum(dim=1).clamp_min(1e-300)
        forward[:, 0] = values / scales[:, 0, None]
        for index in range(1, tokens.shape[1]):
            values = (forward[:, index - 1] @ transition) * probabilities[:, index]
            scales[:, index] = torch.where(
                mask[:, index], values.sum(dim=1).clamp_min(1e-300), 1.0
            )
            forward[:, index] = values / scales[:, index, None]

        likelihood += scales.log().sum()
        backward = torch.ones_like(probabilities)
        for index in range(tokens.shape[1] - 2, -1, -1):
            right = probabilities[:, index + 1] * backward[:, index + 1]
            values = (right @ transition.T) / scales[:, index + 1, None]
            backward[:, index] = torch.where(mask[:, index + 1, None], values, 1.0)

        gamma = forward * backward
        gamma /= gamma.sum(dim=2, keepdim=True).clamp_min(1e-12)
        gamma *= mask[:, :, None]
        initial_counts += gamma[:, 0].sum(dim=0)
        indicators = torch.nn.functional.one_hot(tokens, num_classes=emission.shape[1])
        emission_counts += gamma.flatten(0, 1).T @ indicators.flatten(0, 1).to(emission.dtype)

        if tokens.shape[1] > 1:
            left = forward[:, :-1].flatten(0, 1)
            right = (probabilities[:, 1:] * backward[:, 1:]).flatten(0, 1)
            normalizer = ((left @ transition) * right).sum(dim=1, keepdim=True)
            valid = mask[:, 1:].reshape(-1, 1) & (normalizer > 0)
            weight = torch.where(valid, normalizer.reciprocal(), 0.0)
            transition_counts += transition * (left.T @ (right * weight))

    return initial_counts, transition_counts, emission_counts, likelihood.item()


def radius_graph(torch, features, radius, device):
    """Compute DBSCAN epsilon neighborhoods in bounded GPU batches."""
    from scipy.sparse import csr_matrix, vstack

    vectors = torch.as_tensor(features, device=device, dtype=torch.float64)
    graphs = []
    for offset in range(0, len(vectors), 512):
        block = vectors[offset:offset + 512]
        distances = torch.cdist(block, vectors, compute_mode="donot_use_mm_for_euclid_dist")
        rows, columns = (distances <= radius).nonzero(as_tuple=True)
        graphs.append(csr_matrix(
            (np.ones(len(rows)), (rows.cpu().numpy(), columns.cpu().numpy())),
            shape=(len(block), len(vectors)),
        ))
    return vstack(graphs, format="csr")
