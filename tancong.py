# Nhóm xây dựng một phân hệ Attacker Simulator bằng Python sử dụng thư viện
# socket để sinh lưu lượng mạng mô phỏng ba kịch bản tấn công gồm Port Scan,
# UDP Flood và Brute Force. Các kịch bản này không nhằm khai thác hệ thống
# thật mà được sử dụng để tạo dữ liệu thực nghiệm và kiểm thử khả năng
# phát hiện của IDS trong môi trường localhost.
import socket
import os
import time
import sys



TARGET_IP = "127.0.0.1"
#FULLSCAN
def simulate_scan():
    print(f"\n[+] Đang mô phỏng hành vi Quét cổng (Scan) tới {TARGET_IP}...")
    for port in range(1, 1001):
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(0.005)
        # Gửi gói tin thiết lập kết nối nhanh để AI nhận diện chuỗi cổng thay đổi
        sock.connect_ex((TARGET_IP, port))
        sock.close()
        if port % 250 == 0:
            print(f"-> Đã quét qua {port} cổng...")
    print("Hoàn thành kịch bản Quét cổng.")

#UDPFLOOD
def simulate_udp_flood():
    print(f"\n[+] Đang mô phỏng hành vi UDP Flood tới {TARGET_IP}...")
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    bytes_data = os.urandom(1024) # Tạo 1KB dữ liệu rác
    target_port = 9999
    
    # Xả gói tin liên tục không nghỉ để đẩy cao tần suất, giúp AI nhận diện đúng nhãn DoS
    for i in range(1, 1500):
        sock.sendto(bytes_data, (TARGET_IP, target_port))
        if i % 500 == 0:
            print(f"-> Đã gửi dồn dập {i} gói tin UDP...")
    print("Hoàn thành kịch bản UDP Flood.")
#BRUTEFORCE
def simulate_brute_force():
    print(f"\n[+] Đang mô phỏng đặc trưng lưu lượng của hành vi Brute Force tới cổng 22 của {TARGET_IP}...")
    # Thử kết nối liên tiếp vào một cổng cố định quản trị để tăng thuộc tính lỗi kết nối
    for i in range(1, 60):
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(0.02)
        sock.connect_ex((TARGET_IP, 22))
        sock.close()
        if i % 20 == 0:
            print(f"-> Đã thực hiện nỗ lực kết nối lần thứ {i}...")
        time.sleep(0.01)
    print("Hoàn thành kịch bản mô phỏng Brute Force.")

def main():
    while True:
        print("\n" + "=" * 55)
        print("      KỊCH BẢN THỰC NGHIỆM IDS TRÊN LOCALHOST")
        print("=" * 55)
        print(" 1. Mô phỏng hành vi Quét cổng (Port Scan)")
        print(" 2. Mô phỏng hành vi UDP Flood")
        print(" 3. Mô phỏng hành vi Brute Force")
        print(" 4. Chạy tất cả kịch bản liên tiếp (Scan -> UDP -> Brute)")
        print(" 5. Thoát chương trình")
        print("=" * 55)
        
        try:
            choice = input("Nhập lựa chọn của bạn (1-5): ").strip()
        except (KeyboardInterrupt, EOFError):
            print("\n\n[!] Đã dừng chương trình giả lập.")
            break
            
        if choice == '1':
            simulate_scan()
        elif choice == '2':
            simulate_udp_flood()
        elif choice == '3':
            simulate_brute_force()
        elif choice == '4':
            simulate_scan()
            time.sleep(2)
            simulate_udp_flood()
            time.sleep(2)
            simulate_brute_force()
        elif choice == '5':
            print("Đã thoát.")
            break
        else:
            print("[!] Lựa chọn không hợp lệ, vui lòng nhập số từ 1 đến 5.")

if __name__ == "__main__":
    main()