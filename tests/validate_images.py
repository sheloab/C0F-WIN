# Compare every file C0F reads from an NTFS image with ntfsls/ntfscat (ntfs-3g). usage: validate_images.py IMG ntfs_dump
import sys, subprocess, hashlib
img, dump = sys.argv[1], sys.argv[2]
out = subprocess.run(["ntfsls","-R","-F","-p","/",img],capture_output=True,text=True).stdout
ref=set(); cur=None
for line in out.splitlines():
    if line.endswith(":") and line.startswith("/"): cur=line[:-1].rstrip("/"); continue
    if not line or line in ("./","../") or cur is None or line.endswith("/"): continue
    ref.add((cur+"/"+line).replace("//","/"))
mine={}
for l in subprocess.run([dump,img,"shaall"],capture_output=True,text=True).stdout.splitlines():
    s,p=l.split("\t",1); p=p.replace("\\","/")
    if p.split("/")[1].startswith("$"): continue
    mine[p]=s
print("paths ntfsls=%d c0f=%d only_ntfsls=%d only_c0f=%d"%(len(ref),len(mine),len(ref-set(mine)),len(set(mine)-ref)),flush=True)
for x in sorted(ref-set(mine))[:5]: print("  only ntfsls:",x)
for x in sorted(set(mine)-ref)[:5]: print("  only c0f:",x)
bad=0; n=0
for p in sorted(ref&set(mine)):
    b=hashlib.sha256(subprocess.run(["ntfscat","-q",img,p],capture_output=True).stdout).hexdigest(); n+=1
    if mine[p]!=b: bad+=1; print("  CONTENT MISMATCH",p)
print("content checked=%d mismatch=%d"%(n,bad),flush=True)
