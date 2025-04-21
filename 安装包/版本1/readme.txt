1不使用app，直接用nvr转发方式
container install SCGBServer -v  /data/app/:/data/app/ --hostnet
appm -i -c SCGBServer -f SCbSigServer.tar
appm -i -c SCGBServer -f SCMediaServer.tar
export PATH=/extbin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:bin
export LD_LIBRARY_PATH=/lib:/lib64:/usr/lib:/home/zxlib
./appSignTool_arm_2.5.0 -f /home/sysadm/SCGBServer/bin/ -l /home/sysadm/SCGBServer/lib/ -b bSigServer -v SV00.00.01 -o SCGBServer