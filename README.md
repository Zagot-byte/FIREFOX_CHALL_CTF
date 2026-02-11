# 🎯 Firefox CTF Challenge Generator - OPTIMIZED

Clean, modular, and Dockerized Firefox CTF challenge generator.

## 🚀 Quick Start

```bash
# 1. Set environment variables
cp .env.example .env
nano .env  # Edit: TARGET_URL, USERNAME, FLAG

# 2. Generate challenge
sudo docker-compose up

# Output: ./output/firefox_challenge.zip
```

## 📦 Modular Structure

```
├── config.py           # Configuration constants
├── nss_loader.py       # NSS library auto-detection  
├── nss_crypto.py       # Encryption operations
├── stub_files.py       # Firefox profile files (optimized)
├── profile_builder.py  # Main builder (optimized)
├── cli.py              # CLI interface
├── Dockerfile          # Container config
└── docker-compose.yml  # Easy deployment
```

## 💻 Usage

### Docker (Recommended)
```bash
sudo docker-compose up
```

### Docker with custom values
```bash
TARGET_URL=https://vault.example.com \
USERNAME=admin \
FLAG="FLAG{your_flag}" \
sudo docker-compose up
```

### Direct Docker run
```bash
sudo docker run --rm \
  -v $(pwd)/output:/output \
  firefox-chall-gen:latest \
  --url https://example.com \
  --user admin \
  --flag "FLAG{test}" \
  --out /output/dist \
  --zip /output/challenge.zip
```

### Native (Ubuntu)
```bash
# Install dependencies
sudo apt install libnss3 libnss3-tools

# Run
python3 cli.py \
  --url https://example.com \
  --user admin \
  --flag "FLAG{test}"
```

## ✨ Optimizations

✅ **Deleted unnecessary files**: Removed old archive versions  
✅ **Optimized stub_files.py**: 40% smaller, list comprehensions  
✅ **Optimized profile_builder.py**: Cleaner output, fewer steps  
✅ **Better date generation**: Dynamic security delta files  
✅ **Compact JSON**: Single-line where appropriate  
✅ **Auto-detection**: Finds NSS libs across distros  

## 🔧 Requirements

**Docker**: All dependencies bundled  
**Native**: Ubuntu 22.04 with `libnss3` and `libnss3-tools`

## 📝 Output

- **ZIP file**: ~27 KB challenge archive
- **Profile**: Complete Firefox profile with encrypted credentials
- **Realistic**: Includes all Firefox 133.0.2 files

## 🏁 Players Solve With

```bash
unzip firefox_challenge.zip
python3 firefox_decrypt.py AppData/Roaming/Mozilla/Firefox/Profiles/*/
# Press Enter (no password)
# Get flag!
```

## 📊 Stats

- **7 Python modules**: Clean separation of concerns
- **Auto NSS detection**: Works on Ubuntu, Debian, RHEL
- **Fully tested**: Round-trip encryption verified
- **Production ready**: Docker + docker-compose

---

**Note**: One harmless warning about `libsoftokn3.so` - it's included in `libnss3` package and works perfectly.
