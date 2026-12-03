# GitHub Deployment Instructions

## Step 1: Create Repository on GitHub

1. Go to https://github.com/new
2. Repository name: `campus-eats` (or your preferred name)
3. Description: "Food pre-order system for college students to skip queues"
4. Choose **Public** or **Private**
5. **Do NOT** initialize with README, .gitignore, or license
6. Click "Create repository"

## Step 2: Push Your Code

After creating the repository, run these commands:

```bash
cd C:\Users\Administrator\Desktop\aws

# Add your GitHub repository as remote (replace USERNAME with your GitHub username)
git remote add origin https://github.com/USERNAME/campus-eats.git

# Push your code
git branch -M main
git push -u origin main
```

Replace `USERNAME` with your actual GitHub username.

## Step 3: Verify

1. Refresh your GitHub repository page
2. You should see all files uploaded
3. README.md will display automatically

## Alternative: Using GitHub Desktop

If you have GitHub Desktop installed:

1. Open GitHub Desktop
2. File → Add Local Repository
3. Choose: `C:\Users\Administrator\Desktop\aws`
4. Click "Publish repository"
5. Choose name and visibility
6. Click "Publish"

## Alternative: Manual Upload

If you prefer the web interface:

1. Go to your new repository
2. Click "uploading an existing file"
3. Drag all files from `C:\Users\Administrator\Desktop\aws`
4. Add commit message: "Initial commit"
5. Click "Commit changes"

## What Gets Uploaded

✅ Included (tracked by git):
- app.py
- templates/
- requirements.txt
- README.md
- DEPLOYMENT.md
- PROJECT_SUMMARY.md
- START.md
- .gitignore

❌ Excluded (by .gitignore):
- food_orders.db (database file)
- __pycache__/ (Python cache)
- *.log files

## After Pushing

Your repository will be ready to:
- Share with others
- Deploy to Render/PythonAnywhere
- Clone on other machines
- Accept contributions

## Quick Commands Reference

```bash
# Check git status
git status

# Add new files
git add .

# Commit changes
git commit -m "Your message"

# Push to GitHub
git push

# Pull latest changes
git pull

# View commit history
git log --oneline
```

---

**Current Status:** 
- ✅ Git initialized
- ✅ Files committed locally
- ⏳ Waiting for remote repository setup
