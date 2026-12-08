# .bashrc

if [ -f /etc/bashrc/bashrc ]; then
  . /etc/bashrc/bashrc
fi

if [ -f ~/.python_version  ]; then
  . ~/.python_version
fi

# User specific aliases and functions

# Fichiers en 640 et dossiers en 750 : ni le groupe n'écrit, ni les autres ne lisent.
umask 027
