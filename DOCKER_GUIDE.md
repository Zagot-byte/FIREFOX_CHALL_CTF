# 🔧 How to Use .env with Docker

## Step-by-Step Guide

### 1. Create your .env file
```bash
cd /home/zagot/firefox_chall
cp .env.example .env
```

### 2. Edit the .env file
```bash
nano .env
# or
vim .env
# or
code .env  # VS Code
```

### 3. Set your values in .env
```env
TARGET_URL=https://vault.cyventura.site
USERNAME=administrator
FLAG=CTF{D0ES_TH!S_ST4LL3D_y0U}
```

### 4. Run docker-compose
```bash
sudo docker-compose up
```

Docker Compose will automatically:
- Read the `.env` file
- Pass the variables to the container
- Use them as command arguments

### 5. Find your output
```bash
ls -lh output/
# output/firefox_challenge.zip - your CTF challenge!
```

## 📝 Example Workflow

```bash
# Complete example
cd /home/zagot/firefox_chall

# Create .env from template
cp .env.example .env

# Edit it (example using nano)
nano .env
# Change the values:
#   TARGET_URL=https://my-ctf-site.com
#   USERNAME=admin
#   FLAG=FLAG{my_awesome_flag}
# Save: Ctrl+O, Enter, Exit: Ctrl+X

# Generate challenge
sudo docker-compose up

# Check output
ls -lh output/
# drwxr-xr-x 3 root root 4.0K ... challenge_dist
# -rw-r--r-- 1 root root  27K ... firefox_challenge.zip
```

## 🎯 Quick Commands Reference

```bash
# Method 1: Using .env file (recommended for reuse)
cp .env.example .env
nano .env
sudo docker-compose up

# Method 2: Inline environment variables (one-time use)
TARGET_URL=https://example.com \
USERNAME=admin \
FLAG="FLAG{test}" \
sudo docker-compose up

# Method 3: Direct docker run (no .env needed)
sudo docker run --rm \
  -v $(pwd)/output:/output \
  firefox-chall-gen:latest \
  --url https://example.com \
  --user admin \
  --flag "FLAG{test}" \
  --out /output/dist \
  --zip /output/challenge.zip
```

## 🔍 How It Works

**docker-compose.yml** reads `.env` automatically:
```yaml
environment:
  - TARGET_URL      # Reads from .env
  - USERNAME        # Reads from .env
  - FLAG            # Reads from .env
command: >
  --url "${TARGET_URL:-https://vault.example.com}"
  --user "${USERNAME:-administrator}"
  --flag "${FLAG:-CTF{change_me}}"
```

The `:-` syntax provides defaults if `.env` doesn't exist.

## ✅ Verify Your .env

```bash
# Check your .env file
cat .env

# Should show:
# TARGET_URL=https://your-site.com
# USERNAME=your-username
# FLAG=CTF{your_flag}
```

## 🚨 Important Notes

1. **Don't commit .env** - It contains your flags! (already in .gitignore)
2. **Keep .env.example** - Template for others to copy
3. **Sudo required** - Docker needs elevated permissions
4. **Output ownership** - Files created as root, use `sudo chown` if needed:
   ```bash
   sudo chown -R $USER:$USER output/
   ```
