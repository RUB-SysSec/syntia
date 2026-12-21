FROM debian:10
MAINTAINER Tim Blazytko <tim.blazytko@rub.de>

RUN sed -i 's|http://deb.debian.org/debian|http://archive.debian.org/debian|g; s|http://security.debian.org/debian-security|http://archive.debian.org/debian-security|g' /etc/apt/sources.list && \
    apt-get update -y && \
    # general dependencies
    apt-get install -y wget less vim git htop build-essential screen psmisc && \
    # specific dependencies
    apt-get install -y python-dev python-setuptools ipython python-pip python-pyparsing libglib2.0-dev libffi-dev && \
    pip install orderedset

# unicorn
RUN cd /usr/src && \
    git clone -b v1 https://github.com/unicorn-engine/unicorn.git && \
    cd /usr/src/unicorn && \
    ./make.sh && ./make.sh install && \
    cd /usr/src/unicorn/bindings/python && \
    make install

# capstone
RUN cd /usr/src && \
   git clone -b v4 https://github.com/aquynh/capstone.git && \
   cd /usr/src/capstone && \
   make -j 5 && \
   make install && \
   cd /usr/src/capstone/bindings/python && \
   make -j 5 && \
   make install

# elfesteem
RUN cd /usr/src && \
   git clone https://github.com/serpilliere/elfesteem.git elfesteem && \
   cd elfesteem && \
   python2 setup.py build && \
   python2 setup.py install

# z3
RUN cd /usr/src && \
   git clone -b z3-4.10.2 https://github.com/Z3Prover/z3.git && \
   cd z3 && \
   python scripts/mk_make.py --python && \
   cd build && \
   make -j 5 && \
   make install

# miasm
RUN cd /usr/src && \
   git clone -b v0.1.1 https://github.com/cea-sec/miasm.git && \
   cd miasm && \
   python2 setup.py build && \
   python2 setup.py install

# cleanup
RUN rm -rf /usr/src/*  && \
   rm -rf /var/cache/apt/archives/* && \
   
   # set root password to "root"
   echo "root:root" | chpasswd && \

   # add user
   adduser	 --disabled-password --gecos '' docker

USER docker
WORKDIR /home/docker
