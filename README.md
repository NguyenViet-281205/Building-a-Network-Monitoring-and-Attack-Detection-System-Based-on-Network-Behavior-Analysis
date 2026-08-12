# 🛡️ IDS Service — Hệ thống Phát hiện Xâm nhập Mạng

<p align="center">
  <strong>Intrusion Detection System dựa trên Machine Learning với Dashboard giám sát thời gian thực</strong>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Python-3.10+-3776AB?style=for-the-badge&logo=python&logoColor=white" alt="Python">
  <img src="https://img.shields.io/badge/FastAPI-009688?style=for-the-badge&logo=fastapi&logoColor=white" alt="FastAPI">
  <img src="https://img.shields.io/badge/scikit--learn-F7931E?style=for-the-badge&logo=scikit-learn&logoColor=white" alt="scikit-learn">
  <img src="https://img.shields.io/badge/SQLite-003B57?style=for-the-badge&logo=sqlite&logoColor=white" alt="SQLite">
  <img src="https://img.shields.io/badge/WebSocket-010101?style=for-the-badge&logo=socketdotio&logoColor=white" alt="WebSocket">
</p>

---

## 📋 Mục lục

- [Giới thiệu](#-giới-thiệu)
- [Kiến trúc hệ thống](#-kiến-trúc-hệ-thống)
- [Các loại tấn công phát hiện](#-các-loại-tấn-công-phát-hiện)
- [Cấu trúc dự án](#-cấu-trúc-dự-án)
- [Cài đặt](#-cài-đặt)
- [Sử dụng](#-sử-dụng)
- [Dashboard](#-dashboard)
- [API Reference](#-api-reference)
- [Các Module chi tiết](#-các-module-chi-tiết)
- [Huấn luyện Model](#-huấn-luyện-model)
- [Cấu hình](#-cấu-hình)

---

## 🎯 Giới thiệu

**IDS Service** là hệ thống phát hiện xâm nhập mạng (Network Intrusion Detection System) sử dụng phương pháp **Hybrid** kết hợp phân tích **Host-based** và **Flow-based** với các mô hình **Random Forest**.

### Tính năng chính

- 🔍 **Bắt và phân tích packet real-time** — sử dụng Scapy/PyDivert
- 🧠 **Phát hiện tấn công bằng ML** — 4 mô hình Random Forest (Binary + Multi-class)
- 🔗 **Decision Fusion** — kết hợp kết quả từ nhiều mô hình để tăng độ chính xác
- 🚨 **Quản lý cảnh báo** — lưu trữ SQLite, phân loại severity, quản lý trạng thái
- 📡 **Real-time WebSocket** — đẩy cảnh báo tới Dashboard tức thì
- 📊 **Dashboard web** — giao diện giám sát dark-mode với biểu đồ trực quan
- 🔌 **REST API** — cung cấp dữ liệu cho frontend hoặc hệ thống bên ngoài

---

## 🏗️ Kiến trúc hệ thống

```
┌─────────────────────────────────────────────────────────────────┐
│                        IDS Service                              │
│                                                                 │
│  ┌──────────────┐    ┌──────────────┐    ┌──────────────────┐   │
│  │ NetworkReader │───▶│ RandomJungle │───▶│ DecisionFusion   │   │
│  │ (Packet Cap.) │    │ (ML Models)  │    │ (Kết hợp kq)     │   │
│  └──────────────┘    └──────────────┘    └────────┬─────────┘   │
│                                                    │             │
│                                          ┌─────────▼─────────┐  │
│                                          │   AlertManager     │  │
│                                          │ (Lưu trữ + Quản lý│  │
│                                          │  cảnh báo)         │  │
│                                          └─────────┬─────────┘  │
│                                                    │             │
│                                          ┌─────────▼─────────┐  │
│                                          │   API Server       │  │
│                                          │ (FastAPI + WS)     │  │
│                                          └─────────┬─────────┘  │
│                                                    │             │
└────────────────────────────────────────────────────┼─────────────┘
                                                     │
                                           ┌─────────▼─────────┐
                                           │   Dashboard UI     │
                                           │ (HTML/CSS/JS)      │
                                           └───────────────────┘
```

### Luồng dữ liệu

1. **NetworkReader** bắt packet từ network interface → parse → trích xuất feature
2. **RandomJungle** chạy 4 model ML: Host Binary, Flow Binary, Host Multi-class, Flow Multi-class
3. **DecisionFusion** kết hợp kết quả → đưa ra dự đoán cuối cùng (label + confidence)
4. **AlertManager** lưu cảnh báo vào SQLite + broadcast qua WebSocket
5. **API Server** cung cấp REST endpoints cho Dashboard query dữ liệu
6. **Dashboard UI** hiển thị real-time alerts + biểu đồ thống kê

---

## ⚔️ Các kịch bản tấn công thử nghiệm

Hệ thống được thiết kế để phát hiện và cảnh báo trực quan đối với **3 kịch bản tấn công chính**:

| Kịch bản tấn công | Loại hình phát hiện | Mức nghiêm trọng | Mô tả chi tiết |
|:---|:---:|:---:|:---|
| **UDP Flood** | Flow-based | 🔴 Critical | Tấn công từ chối dịch vụ (DoS) bằng cách gửi dồn dập lượng lớn gói tin UDP đến cổng đích. |
| **Port Scan (Quét cổng)** | Host-based | 🟠 High | Quét hàng loạt cổng kết nối TCP/UDP trên máy chủ nhằm tìm kiếm dịch vụ có lỗ hổng (FullScan/SynScan/UdpScan). |
| **Brute Force (Dò mật khẩu)** | Host-based | 🔴 Critical | Hành vi thử nghiệm kết nối/đăng nhập sai liên tiếp vào các cổng quản trị dịch vụ (SSH, RDP, Telnet). |

---

## 📁 Cấu trúc dự án

```
Ids Service/
├── app.py                      # Entry point — khởi chạy IDS + API server
├── requirements.txt            # Python dependencies
├── README.md
│
├── NetworkReader/              # Module bắt & phân tích packet
│   ├── NetworkReaderPipeLine.py
│   ├── Data/
│   │   ├── Enums/              # Direction, L4Protocol
│   │   └── ValueObjects/       # PacketMeta, FlowKey, FeatureVector
│   └── Services/
│       ├── PacketCaptureService.py
│       ├── PacketParserService.py
│       ├── FlowBased/          # Flow table, sliding window, feature extract
│       └── HostBased/          # Host behavior, sliding window, feature extract
│
├── RandomJungle/               # Module ML Models
│   ├── Preprocessor.py         # Tiền xử lý feature
│   ├── Data/
│   │   ├── Labels.py           # Enum labels (Binary, Host, Flow, Final)
│   │   ├── ModelOutputs.py     # Dataclass kết quả model
│   │   └── FeatureSets.py      # Dataclass feature sets
│   └── Models/                 # Random Forest models
│       ├── RfHostBin.py
│       ├── RfFlowBin.py
│       ├── RfHostMulti.py
│       └── RfFlowMulti.py
│
├── DecisionFusion/             # Module kết hợp kết quả
│   └── DecisionFusion.py
│
├── AlertManager/               # Module quản lý cảnh báo
│   ├── models.py               # Alert dataclass, Severity, Status
│   ├── database.py             # SQLite CRUD, filter, statistics
│   └── manager.py              # Core manager (IDS → DB → WebSocket)
│
├── Api/                        # Module API server
│   ├── server.py               # FastAPI app, REST + WebSocket endpoints
│   └── websocket_manager.py    # WebSocket connection manager
│
├── Dashboard/                  # Module Dashboard UI
│   ├── index.html              # Trang chính
│   ├── styles.css              # Dark-mode CSS, glassmorphism
│   └── app.js                  # WebSocket client, charts, DOM logic
│
├── Train/                      # Model training
│   ├── RfTrainer.py
│   ├── TrainScript.py
│   ├── hostBin.pkl             # (gitignored)
│   ├── flowBin.pkl             # (gitignored)
│   ├── hostMulti.pkl           # (gitignored)
│   └── flowMulti.pkl           # (gitignored)
│
├── Dataset/                    # Training datasets
│   ├── HostBinDataset.csv
│   ├── HostMultiDataset.csv
│   └── FlowMultiDataset.csv
│
├── Evaluation/                 # Đánh giá model
│   └── EvaluationScript.py
│
└── Logger/                     # Log dự đoán
    └── logs/                   # (gitignored)
```

---

## 🚀 Cài đặt

### Yêu cầu hệ thống

- **Hệ điều hành**: Windows 10/11
- **Python**: Phiên bản 3.10 trở lên
- **Trình điều khiển bắt gói tin**: Yêu cầu cài đặt **Npcap** (tải tại [npcap.com](https://npcap.com/)) để hỗ trợ capture lưu lượng mạng thực tế ổn định. (Lưu ý cài đặt Npcap ở chế độ tương thích WinPcap API).
- **Quyền hạn**: **Administrator** (bắt buộc phải chạy Terminal dưới quyền Admin để khởi tạo driver bắt gói tin mạng).

### Các bước cài đặt

1. **Clone repository**

```bash
git clone https://github.com/<username>/ids-service.git
cd ids-service
```

2. **Tạo virtual environment**

```bash
python -m venv .venv
.venv\Scripts\activate
```

3. **Cài đặt dependencies**

```bash
pip install -r requirements.txt
```

4. **Huấn luyện model** (nếu chưa có file `.pkl`)

```bash
python Train/TrainScript.py
```

---

## 🖥️ Sử dụng

### Khởi chạy hệ thống

> [!IMPORTANT]
> Bạn **bắt buộc** phải mở Command Prompt hoặc PowerShell dưới quyền **Administrator** (Run as Administrator) để dịch vụ WinDivert của Windows có thể mở và bắt gói tin mạng thực tế.

```bash
# Đảm bảo terminal đang chạy với quyền Administrator
python app.py
```

Khi chạy, hệ thống sẽ:
1. Tự động cấu hình mã hóa console sang UTF-8 trên Windows (tránh lỗi font/emoji)
2. Load 4 ML models từ `Train/*.pkl`
3. Khởi tạo AlertManager (SQLite database với WAL mode thread-safe)
4. Tự động chạy API server background tại cổng **8000**
5. Bắt đầu monitor network traffic và đẩy dữ liệu cảnh báo lên Dashboard real-time

### Truy cập Dashboard

Mở browser và truy cập giao diện quản trị thời gian thực tại:

```
http://localhost:8000
```

### ⚔️ Mô phỏng kịch bản tấn công (Kiểm thử hệ thống)

Để kiểm tra khả năng phát hiện và đẩy cảnh báo tức thì lên Dashboard của mô hình, bạn chạy script giả lập tấn công đi kèm:

1. Mở thêm một Terminal mới.
2. Chạy file giả lập bằng lệnh:
   ```bash
   python tancong.py
   ```
3. Nhập lựa chọn từ `1` đến `4` để gửi lưu lượng tấn công mô phỏng:
   * **Phím 1**: Giả lập quét cổng (Port Scan).
   * **Phím 2**: Giả lập xả gói tin UDP Flood.
   * **Phím 3**: Giả lập dò quét mật khẩu Brute Force (cổng 22).
   * **Phím 4**: Chạy tuần tự tất cả kịch bản trên.

Hệ thống IDS chạy ở Terminal chính sẽ lập tức bắt gói tin, trích xuất đặc trưng hành vi và đẩy cảnh báo trực tiếp lên giao diện Dashboard.

### Dừng hệ thống

Nhấn `Ctrl + C` tại cửa sổ Terminal đang chạy `app.py`.

---

## 📊 Dashboard

Dashboard web cung cấp giao diện giám sát trực quan với các tính năng:

### Thành phần chính

| Thành phần | Mô tả |
|:---:|:---|
| **Stats Cards** | 4 thẻ thống kê: Total Alerts, Critical (New), Active Alerts, Last Hour |
| **Real-time Feed** | Danh sách cảnh báo live, auto-update qua WebSocket |
| **Donut Chart** | Phân bố các loại tấn công |
| **Timeline Chart** | Số lượng alert theo thời gian (24h) |
| **Alert Table** | Bảng chi tiết với filter, search, pagination |

### Tính năng

- ⚡ **Real-time**: Cảnh báo mới xuất hiện ngay lập tức qua WebSocket
- 🔍 **Tìm kiếm**: Search theo IP, loại tấn công, flow
- 🏷️ **Filter**: Lọc theo severity (Critical/High/Medium/Low) và status (New/Acknowledged/Resolved)
- ✅ **Quản lý**: Acknowledge hoặc Resolve cảnh báo trực tiếp từ bảng
- 📱 **Responsive**: Hiển thị tốt trên mọi kích thước màn hình
- 🔄 **Auto-reconnect**: Tự kết nối lại WebSocket khi mất kết nối

---

## 🔌 API Reference

Base URL: `http://localhost:8000`

### REST Endpoints

#### Alerts

| Method | Endpoint | Mô tả |
|:---:|:---|:---|
| `GET` | `/api/alerts` | Danh sách cảnh báo |
| `GET` | `/api/alerts/{id}` | Chi tiết cảnh báo |
| `PATCH` | `/api/alerts/{id}/status` | Cập nhật trạng thái |

**GET /api/alerts** — Query Parameters:

| Parameter | Type | Mô tả |
|:---|:---:|:---|
| `alert_type` | string | Filter theo loại (VD: `SynFlood`) |
| `severity` | int | Filter theo mức: 0=Low, 1=Medium, 2=High, 3=Critical |
| `status` | int | Filter theo trạng thái: 0=New, 1=Acknowledged, 2=Resolved |
| `search` | string | Tìm kiếm theo IP, flow_key, alert_type |
| `limit` | int | Số lượng trả về (mặc định: 50, tối đa: 200) |
| `offset` | int | Vị trí bắt đầu (phân trang) |

**PATCH /api/alerts/{id}/status** — Request Body:

```json
{
  "status": 1
}
```

> `0` = New, `1` = Acknowledged, `2` = Resolved

#### Statistics

| Method | Endpoint | Mô tả |
|:---:|:---|:---|
| `GET` | `/api/stats/summary` | Thống kê tổng quan |
| `GET` | `/api/stats/timeline` | Dữ liệu timeline cho charts |

**GET /api/stats/timeline** — Query Parameters:

| Parameter | Type | Mô tả |
|:---|:---:|:---|
| `hours` | int | Khoảng thời gian (mặc định: 24, tối đa: 168) |
| `bucket_minutes` | int | Nhóm theo phút (mặc định: 10) |

#### System

| Method | Endpoint | Mô tả |
|:---:|:---|:---|
| `GET` | `/api/system/status` | Trạng thái hệ thống IDS |

### WebSocket

| Endpoint | Mô tả |
|:---|:---|
| `ws://localhost:8000/ws/alerts` | Nhận cảnh báo real-time |

**Message types nhận được:**

```json
// Khi kết nối lần đầu
{"type": "initial_alerts", "data": [...]}

// Khi có cảnh báo mới
{"type": "new_alert", "data": {...}}

// Phản hồi ping
{"type": "pong"}
```

---

## 🧩 Các Module chi tiết

### NetworkReader

Bắt packet từ network interface, parse thành `PacketMeta`, rồi trích xuất feature qua 2 pipeline song song:

- **Flow-based Pipeline**: `FlowTable → SlidingWindow → FeatureExtract`
  - Phân tích theo flow (cặp src-dst IP/port)
  - Features: packets/sec, bytes/sec, duration, forward ratio, SYN/RST ratio
  
- **Host-based Pipeline**: `HostBehavior → SlidingWindow → FeatureExtract`
  - Phân tích hành vi của từng host (source IP)
  - Features: unique ports, port entropy, connection rate, failed ratio

### RandomJungle (ML Models)

4 mô hình Random Forest:

| Model | Input | Output |
|:---:|:---:|:---:|
| **RfHostBin** | Host features | Benign / Attack |
| **RfFlowBin** | Flow features | Benign / Attack |
| **RfHostMulti** | Host features | SynScan / UdpScan / FullScan / BruteForce |
| **RfFlowMulti** | Flow features | SynFlood / UdpFlood |

### DecisionFusion

Kết hợp kết quả từ 4 model:
1. Nếu cả 2 binary model đều nói **Benign** → Benign
2. Nếu binary nói **Attack** → chạy multi-class model tương ứng
3. Nếu có 2 kết quả multi-class → chọn theo `binary_confidence × multi_confidence`

### AlertManager

- **models.py**: Dataclass `Alert` với 19 fields (ID, timestamp, type, severity, network context, model outputs, status)
- **database.py**: SQLite với WAL mode, thread-safe, indexes trên timestamp/severity/type/status
- **manager.py**: Bridge giữa IDS detection → DB storage → WebSocket broadcast

### API Server

- FastAPI với CORS middleware
- Serve Dashboard static files tại `/`
- 7 REST endpoints + 1 WebSocket endpoint
- Thread-safe: API chạy trên thread riêng, IDS chạy trên main thread

---

## 🏋️ Huấn luyện Model

```bash
python Train/TrainScript.py
```

Datasets nằm trong thư mục `Dataset/`:
- `HostBinDataset.csv` — Host binary classification
- `HostMultiDataset.csv` — Host multi-class classification  
- `FlowMultiDataset.csv` — Flow multi-class classification

Đánh giá model:

```bash
python Evaluation/EvaluationScript.py
```

---

## ⚙️ Cấu hình

Các thông số cấu hình trong `app.py`:

| Thông số | Giá trị mặc định | Mô tả |
|:---|:---:|:---|
| `LOCAL_IP` | `192.168.1.165` | IP máy local (để xác định direction) |
| `IFACE` | `Ethernet` | Network interface |
| `flow_timeout` | `30s` | Timeout cho flow |
| `window_size` | `10` | Kích thước sliding window |
| `API port` | `8000` | Port cho Dashboard & API |
| `DB path` | `AlertManager/data/alerts.db` | Đường dẫn SQLite database |

> **Lưu ý**: Thay đổi `LOCAL_IP` cho phù hợp với IP máy của bạn trước khi chạy.

---

## 📄 License

Dự án phục vụ mục đích học tập và nghiên cứu tại Học viện Kỹ thuật Mật mã (KMA).

---

<p align="center">
  <sub>Built with ❤️ for network security research</sub>
</p>
