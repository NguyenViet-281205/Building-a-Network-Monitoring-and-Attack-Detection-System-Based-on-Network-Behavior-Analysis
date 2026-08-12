import sys
from pathlib import Path

# Thêm thư mục gốc của dự án và thư mục Train vào sys.path để tránh lỗi import
PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.append(str(PROJECT_ROOT))
sys.path.append(str(PROJECT_ROOT / "Train"))

from RfTrainer import RfTrainer

def main():
    PROJECT_ROOT = Path(__file__).resolve().parents[1]

    dest_dir = PROJECT_ROOT / "Train"

    FlowBinTrainer = RfTrainer(
        str(PROJECT_ROOT / "Dataset/FlowBinDataset.csv"),
        str(dest_dir)
    )
    FlowBinTrainer.train_flow_binary()

    HostBinTrainer = RfTrainer(
        str(PROJECT_ROOT / "Dataset/HostBinDataset.csv"),
        str(dest_dir)
    )
    HostBinTrainer.train_host_binary()

    FlowMultiTrainer = RfTrainer(
        str(PROJECT_ROOT / "Dataset/FlowMultiDataset.csv"),
        str(dest_dir)
    )
    FlowMultiTrainer.train_flow_multi()

    HostMultiTrainer = RfTrainer(
        str(PROJECT_ROOT / "Dataset/HostMultiDataset.csv"),
        str(dest_dir)
    )
    HostMultiTrainer.train_host_multi()

if __name__ == "__main__":
    main()
